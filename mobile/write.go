package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Writing items, the trash and the history (OI-89): the calls of the desktop app's editor, trash and history over the
// same logic (internal/vaultapp write.go, history.go, restore.go). Concealed values go into the core through a draft;
// they come out only one at a time on an explicit action (RevealField, RevealDiffValue).

// GeneratePassword returns a random password of 20 characters.
func (x *App) GeneratePassword() (string, error) { return x.b.GeneratePassword() }

// CreateItem creates an item in a writable vault and returns its id. The draft is a vaultapp.ItemDraft: a concealed field that
// the user did not change has its id and no value, which stays in the core and never reaches the app.
func (x *App) CreateItem(vaultID, draft string) (string, error) {
	d, err := fromJSON[vaultapp.ItemDraft](draft)
	if err != nil {
		return "", err
	}
	return x.b.CreateItem(vaultID, d)
}

// UpdateItem writes a new revision of a live item. CodeNotFound when another device changed the item since the app
// read it (the app reloads it).
func (x *App) UpdateItem(itemID, draft string) error {
	d, err := fromJSON[vaultapp.ItemDraft](draft)
	if err != nil {
		return err
	}
	return x.b.UpdateItem(itemID, d)
}

// SaveToPersonal saves a draft that a vault no longer takes (CodeWriteLost) as a new item of the personal vault and
// returns its id. The app calls it only when the user chose that. itemID is the item that the draft changes ("" for a
// new one): its kept fields are copied, its attachments are not. CodeNoCopies when the policy of the vault's org forbids
// copies.
func (x *App) SaveToPersonal(itemID, draft string) (string, error) {
	d, err := fromJSON[vaultapp.ItemDraft](draft)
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

// ListTrash lists the items in the trash, most recently trashed first.
func (x *App) ListTrash() (string, error) { return asJSON(x.b.ListTrash()) }

// History returns the verified history of a live item.
func (x *App) History(itemID string) (string, error) { return asJSON(x.b.GetHistory(itemID)) }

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
func (x *App) Diff(itemID string, fromRev, toRev int64) (string, error) {
	from, to, err := revs(fromRev, toRev)
	if err != nil {
		return "", err
	}
	return asJSON(x.b.GetDiff(itemID, from, to))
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
