package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Writing items, the trash and the history (OI-89): the calls of the desktop app's editor, trash and history over the
// same logic (internal/vaultapp write.go, history.go, restore.go). Concealed values go into the core through a draft;
// they come out only one at a time on an explicit action (RevealField, RevealDiffValue).

// ItemDraft is the input of CreateItem and UpdateItem, built with NewItemDraft and the Add and Keep methods (gobind
// translates no slices). A concealed field of an existing item that the user did not change is passed with
// KeepField: its value stays in the core and never reaches the app.
type ItemDraft struct{ d vaultapp.ItemDraft }

// NewItemDraft starts a draft of an item of type typ ("login", "note", "card", "identity", "ssh-key", "api-key" or
// "totp").
func NewItemDraft(typ, title, notes string) *ItemDraft {
	return &ItemDraft{d: vaultapp.ItemDraft{Type: typ, Title: title, Notes: notes, URLs: []string{}, Tags: []string{},
		Fields: []vaultapp.DraftField{}}}
}

// AddURL adds a URL; empty ones are dropped.
func (d *ItemDraft) AddURL(url string) { d.d.URLs = append(d.d.URLs, url) }

// AddTag adds a tag; empty ones are dropped.
func (d *ItemDraft) AddTag(tag string) { d.d.Tags = append(d.d.Tags, tag) }

// AddField adds a field with its value (a new field or a changed one); a field with an empty value is dropped.
func (d *ItemDraft) AddField(kind, label, value string) {
	d.d.Fields = append(d.d.Fields, vaultapp.DraftField{Kind: kind, Label: &label, Value: &value})
}

// KeepField adds the existing field id (from Item.Fields of the revision shown) with its stored value.
func (d *ItemDraft) KeepField(id, kind, label string) {
	d.d.Fields = append(d.d.Fields, vaultapp.DraftField{ID: &id, Kind: kind, Label: &label})
}

// SetTotpSecret sets the TOTP secret (base32); "" removes it. Without a call the stored secret stays.
func (d *ItemDraft) SetTotpSecret(secret string) { d.d.TotpSecret = &secret }

// draftOf returns the draft of d, CodeInvalid for nil.
func draftOf(d *ItemDraft) (vaultapp.ItemDraft, error) {
	if d == nil {
		return vaultapp.ItemDraft{}, vaultapp.CodeInvalid
	}
	return d.d, nil
}

// GeneratePassword returns a random password of 20 characters.
func (x *App) GeneratePassword() (string, error) { return x.b.GeneratePassword() }

// CreateItem creates an item in a writable vault and returns its id.
func (x *App) CreateItem(vaultID string, draft *ItemDraft) (string, error) {
	d, err := draftOf(draft)
	if err != nil {
		return "", err
	}
	return x.b.CreateItem(vaultID, d)
}

// UpdateItem writes a new revision of a live item. CodeNotFound when another device changed the item since the app
// read it (the app reloads it).
func (x *App) UpdateItem(itemID string, draft *ItemDraft) error {
	d, err := draftOf(draft)
	if err != nil {
		return err
	}
	return x.b.UpdateItem(itemID, d)
}

// SaveToPersonal saves a draft that a vault no longer takes (CodeWriteLost) as a new item of the personal vault and
// returns its id. The app calls it only when the user chose that. itemID is the item that the draft changes ("" for a
// new one): its kept fields are copied, its attachments are not. CodeNoCopies when the policy of the vault's org forbids
// copies.
func (x *App) SaveToPersonal(itemID string, draft *ItemDraft) (string, error) {
	d, err := draftOf(draft)
	if err != nil {
		return "", err
	}
	return x.b.SaveToPersonal(itemID, d)
}

// MoveToTrash moves a live item to the trash.
func (x *App) MoveToTrash(itemID string) error { return x.b.MoveToTrash(itemID) }

// RestoreItem restores a trashed item.
func (x *App) RestoreItem(itemID string) error { return x.b.RestoreItem(itemID) }

// PurgeItem deletes a trashed item for good.
func (x *App) PurgeItem(itemID string) error { return x.b.PurgeItem(itemID) }

// TrashedItem is one item in the trash.
type TrashedItem struct {
	ID      string
	VaultID string
	// Type is "" for an item this client does not support.
	Type  string
	Title string
	// TrashedAt and PurgeAt are RFC 3339 times; the server purges the item at PurgeAt.
	TrashedAt string
	PurgeAt   string
	// Writable is false in a vault this account only reads: it can be neither restored nor purged.
	Writable bool
}

// TrashList is a list of trashed items.
type TrashList struct{ v []TrashedItem }

// Len returns the number of items.
func (l *TrashList) Len() int { return len(l.v) }

// Get returns item i, nil if i is out of range.
func (l *TrashList) Get(i int) *TrashedItem { return get(l.v, i) }

// ListTrash lists the items in the trash, most recently trashed first.
func (x *App) ListTrash() (*TrashList, error) {
	ts, err := x.b.ListTrash()
	if err != nil {
		return nil, err
	}
	out := make([]TrashedItem, 0, len(ts))
	for _, t := range ts {
		out = append(out, TrashedItem{ID: t.ID, VaultID: t.VaultID, Type: deref(t.Type), Title: t.Title,
			TrashedAt: t.TrashedAt, PurgeAt: t.PurgeAt, Writable: t.Writable})
	}
	return &TrashList{v: out}, nil
}

// Version is one version of an item's history.
type Version struct {
	Rev int64
	By  string
	// Change is "created", "changed", "trashed" or "restored".
	Change string
	// ChangedPaths are the parts the version changed ("title", "url", "field", "notes", "totp", …).
	ChangedPaths *StringList
	Current      bool
}

// VersionList is a list of versions.
type VersionList struct{ v []Version }

// Len returns the number of versions.
func (l *VersionList) Len() int { return len(l.v) }

// Get returns version i, nil if i is out of range.
func (l *VersionList) Get(i int) *Version { return get(l.v, i) }

// History is the verified history of an item, newest version first.
type History struct {
	Versions *VersionList
	// Withheld is set when the server did not serve older versions (HI-4).
	Withheld bool
}

// History returns the verified history of a live item.
func (x *App) History(itemID string) (*History, error) {
	h, err := x.b.GetHistory(itemID)
	if err != nil {
		return nil, err
	}
	vs := make([]Version, 0, len(h.Versions))
	for _, v := range h.Versions {
		vs = append(vs, Version{Rev: int64(v.Rev), By: v.By, Change: v.Change, //nolint:gosec // G115: a revision number
			ChangedPaths: stringList(v.ChangedPaths), Current: v.Current})
	}
	return &History{Versions: &VersionList{v: vs}, Withheld: h.Withheld}, nil
}

// DiffEntry is one change between two versions. A secret change has no values (RevealDiffValue shows one).
type DiffEntry struct {
	ID string
	// Path is "type", "title", "url", "field", "notes", "totp", "passkey", "ssh", "agent", "tag",
	// "attachment" or "trashed".
	Path string
	// FieldKind and Label name the field of a "field" change.
	FieldKind string
	Label     string
	// Kind is "added", "removed" or "changed".
	Kind   string
	Secret bool
	// Old and New are the values of a change that is not secret, "" when absent.
	Old string
	New string
}

// DiffList is a list of changes.
type DiffList struct{ v []DiffEntry }

// Len returns the number of changes.
func (l *DiffList) Len() int { return len(l.v) }

// Get returns change i, nil if i is out of range.
func (l *DiffList) Get(i int) *DiffEntry { return get(l.v, i) }

// revs checks two revision numbers from the app.
func revs(from, to int64) (uint64, uint64, error) {
	if from < 0 {
		return 0, 0, vaultapp.CodeInvalid
	}
	if to < 0 {
		return 0, 0, vaultapp.CodeInvalid
	}
	return uint64(from), uint64(to), nil
}

// Diff returns the changes from version fromRev to version toRev of an item, without secret values.
func (x *App) Diff(itemID string, fromRev, toRev int64) (*DiffList, error) {
	from, to, err := revs(fromRev, toRev)
	if err != nil {
		return nil, err
	}
	ds, err := x.b.GetDiff(itemID, from, to)
	if err != nil {
		return nil, err
	}
	out := make([]DiffEntry, 0, len(ds))
	for _, d := range ds {
		out = append(out, DiffEntry{ID: d.ID, Path: d.Path, FieldKind: deref(d.FieldKind), Label: deref(d.Label),
			Kind: d.Kind, Secret: d.Secret, Old: deref(d.Old), New: deref(d.New)})
	}
	return &DiffList{v: out}, nil
}

// RevealDiffValue returns one value of a secret change on an explicit user action: the newer value when newer is set,
// else the older one ("" when the change added or removed it). TOTP and passkey values never leave (CodeInvalid).
func (x *App) RevealDiffValue(itemID string, fromRev, toRev int64, entryID string, newer bool) (string, error) {
	from, to, err := revs(fromRev, toRev)
	if err != nil {
		return "", err
	}
	v, err := x.b.RevealDiffValue(itemID, from, to, entryID)
	if err != nil {
		return "", err
	}
	if newer {
		return deref(v.New), nil
	}
	return deref(v.Old), nil
}

// RestoreVersion writes the content of an older version as a new revision of the item.
func (x *App) RestoreVersion(itemID string, rev int64) error {
	r, _, err := revs(rev, 0)
	if err != nil {
		return err
	}
	return x.b.RestoreVersion(itemID, r)
}
