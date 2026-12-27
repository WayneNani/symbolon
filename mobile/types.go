package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// The result types of the surface. gobind translates structs with exported fields of simple types; slices other
// than []byte it does not, so lists are types with Len and Get. Optional values are "" when absent.

// Setup reports whether this installation holds a device.
type Setup struct {
	// Kind is "ready" (a device exists), "new" (no device yet) or "pairing" (a pairing waits for the other device).
	Kind string
	// KeyStore is the key store of the device or the one a new device would use.
	KeyStore string
	// Code is the pairing code while Kind is "pairing".
	Code string
}

// SyncStatus is the outcome of the last sync.
type SyncStatus struct {
	// State is "ok", "offline" (the server could not be reached) or "error" (see Problem).
	State string
	// LastSync is the RFC 3339 time of the last complete sync, "" before the first.
	LastSync string
	// Problem is the code of the last failed sync, "" after success.
	Problem string
	// Device is "confirmed" or "unconfirmed" (07 UC-1: an unconfirmed device reads only).
	Device string
	// FailedVaults counts the vaults that could not be synced; the others are usable.
	FailedVaults int
	// MaintenancePending is set when the account needs a step that this device cannot do now (a pending rotation on
	// an unconfirmed, forked or offline device); the app does every other maintenance step itself (OI-73).
	MaintenancePending bool
	// LocalCopy is set while the app reads this device's own validated copy because the server was unreachable or
	// served a fork at unlock (07 CS-18): nothing is written; every sync tries the server again.
	LocalCopy bool
}

func syncStatus(s vaultapp.SyncStatus) *SyncStatus {
	return &SyncStatus{State: s.State, LastSync: deref(s.LastSync), Problem: deref(s.Problem), Device: s.Device,
		FailedVaults: len(s.FailedVaults), MaintenancePending: s.MaintenancePending, LocalCopy: s.LocalCopy}
}

// Vault is one vault of the overview.
type Vault struct {
	ID        string
	Name      string
	Section   string // "personal", "secrets", "family" or "team"
	ItemCount int
	Writable  bool
}

// VaultList is a list of vaults.
type VaultList struct{ v []Vault }

// Len returns the number of vaults.
func (l *VaultList) Len() int { return len(l.v) }

// Get returns vault i, nil if i is out of range.
func (l *VaultList) Get(i int) *Vault { return get(l.v, i) }

// Overview counts the items and lists the vaults.
type Overview struct {
	AllCount          int
	FavoriteCount     int
	TrashCount        int
	SecurityAttention int
	Vaults            *VaultList
	// Alerts counts the entries of the notification area (App.Alerts); Alarm is set while a transparency alarm or an
	// open break-glass request stands.
	Alerts int
	Alarm  bool
	// Waiting counts the vaults that wait for the acceptance of their owner (App.WaitingVaults); MoreWaiting: there
	// are more.
	Waiting     int
	MoreWaiting bool
	// Tags are the tags in use, the most used first.
	Tags *TagList
	// Places are the places of the ways to sign in, by name.
	Places *StringList
}

func overview(o vaultapp.Overview) *Overview {
	vs := make([]Vault, 0, len(o.Vaults))
	for _, v := range o.Vaults {
		vs = append(vs, Vault{ID: v.ID, Name: v.Name, Section: v.Section, ItemCount: v.ItemCount,
			Writable: v.Writable})
	}
	return &Overview{AllCount: o.AllCount, FavoriteCount: o.FavoriteCount, TrashCount: o.TrashCount,
		SecurityAttention: o.SecurityAttention, Vaults: &VaultList{v: vs}, Alerts: o.Alerts, Alarm: o.Alarm,
		Waiting: o.Waiting, MoreWaiting: o.MoreWaiting, Tags: tagList(o.Tags), Places: stringList(o.Places)}
}

// StringList is a list of strings.
type StringList struct{ v []string }

// Len returns the number of strings.
func (l *StringList) Len() int { return len(l.v) }

// Get returns string i, "" if i is out of range.
func (l *StringList) Get(i int) string {
	if p := get(l.v, i); p != nil {
		return *p
	}
	return ""
}

func stringList(v []string) *StringList { return &StringList{v: append([]string{}, v...)} }

// ItemSummary is one row of an item list: no concealed values.
type ItemSummary struct {
	ID      string
	VaultID string
	// Type is the item type ("login", "note", …), "" for an item this client does not support (IT-9).
	Type     string
	Title    string
	Subtitle string
	// Badges are "passkey", "2fa", "shared", "exposed", "reused", "weak", "old".
	Badges   *StringList
	Favorite bool
	// CopyFieldID is the field id of the item's password, "" if it has none.
	CopyFieldID string
}

// ItemList is a list of item summaries.
type ItemList struct{ v []ItemSummary }

// Len returns the number of items.
func (l *ItemList) Len() int { return len(l.v) }

// Get returns item i, nil if i is out of range.
func (l *ItemList) Get(i int) *ItemSummary { return get(l.v, i) }

func itemList(in []vaultapp.ItemSummary) *ItemList {
	out := make([]ItemSummary, 0, len(in))
	for _, s := range in {
		out = append(out, ItemSummary{ID: s.ID, VaultID: s.VaultID, Type: deref(s.Type), Title: s.Title,
			Subtitle: s.Subtitle, Badges: stringList(s.Badges), Favorite: s.Favorite, CopyFieldID: deref(s.CopyFieldID)})
	}
	return &ItemList{v: out}
}

// Field is a field of an item. Value is "" for a concealed field: its value leaves only through RevealField or
// CopyField. The id names the field in the revision shown (a newer revision never answers to it).
type Field struct {
	ID        string
	Kind      string
	Label     string
	Concealed bool
	Value     string
}

// FieldList is a list of fields.
type FieldList struct{ v []Field }

// Len returns the number of fields.
func (l *FieldList) Len() int { return len(l.v) }

// Get returns field i, nil if i is out of range.
func (l *FieldList) Get(i int) *Field { return get(l.v, i) }

// Item is a verified, decrypted item without concealed values, TOTP seed or passkey key.
type Item struct {
	ID      string
	VaultID string
	Type    string
	Title   string
	URLs    *StringList
	Fields  *FieldList
	Notes   string
	Tags    *StringList
	// HasTotp is set when the item has a TOTP configuration (TotpCode gives the current code).
	HasTotp     bool
	TotpIssuer  string
	TotpAccount string
	// PasskeyRPID is the relying party of a stored passkey, "" without one.
	PasskeyRPID string
	// SignIn are the ways to sign in outside the item.
	SignIn   *SignInList
	Favorite bool
	Versions int64
	// ModifiedBy names the author of the current revision.
	ModifiedBy string
	// Attachments are the item's attachments (files.go).
	Attachments *AttachmentList
}

func item(d vaultapp.ItemDetail) *Item {
	fs := make([]Field, 0, len(d.Fields))
	for _, f := range d.Fields {
		fs = append(fs, Field{ID: f.ID, Kind: f.Kind, Label: deref(f.Label), Concealed: f.Concealed,
			Value: deref(f.Value)})
	}
	it := &Item{ID: d.ID, VaultID: d.VaultID, Type: deref(d.Type), Title: d.Title, URLs: stringList(d.URLs),
		Fields: &FieldList{v: fs}, Notes: deref(d.Notes), Tags: stringList(d.Tags), SignIn: signInList(d.SignIn), Favorite: d.Favorite,
		Versions: int64(d.Versions), ModifiedBy: d.LastModified.By, //nolint:gosec // G115: a revision count
		Attachments: attachmentList(d.Attachments)}
	if d.TOTP != nil {
		it.HasTotp, it.TotpIssuer, it.TotpAccount = true, deref(d.TOTP.Issuer), deref(d.TOTP.Account)
	}
	if d.Passkey != nil {
		it.PasskeyRPID = d.Passkey.RPID
	}
	return it
}

// TotpCode is the current TOTP code of an item.
type TotpCode struct {
	Code   string
	Period int64
	// ValidUntil is the end of the code's period in Unix milliseconds.
	ValidUntil int64
}

// Candidate is a login that matches an autofill target: no secret (spec 04 AF-6).
type Candidate struct {
	ItemID   string
	Title    string
	Username string
}

// CandidateList is a list of autofill candidates.
type CandidateList struct{ v []Candidate }

// Len returns the number of candidates.
func (l *CandidateList) Len() int { return len(l.v) }

// Get returns candidate i, nil if i is out of range.
func (l *CandidateList) Get(i int) *Candidate { return get(l.v, i) }

// Login is the credential of the login the user picked for autofill.
type Login struct {
	Username string
	Password string
}

// get returns a pointer to a copy of element i of v, nil if i is out of range.
func get[T any](v []T, i int) *T {
	if i < 0 {
		return nil
	}
	if i >= len(v) {
		return nil
	}
	e := v[i]
	return &e
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
