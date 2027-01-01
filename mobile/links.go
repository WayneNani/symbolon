package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Share links (OI-89, spec/08) as the desktop app creates them (internal/vaultapp links.go): chosen parts of an item,
// never a TOTP secret or a passkey, within the org policy of its vault (13 PO-6). The link of a new share carries its
// key: Go puts it on the clipboard (marked sensitive, cleared like a copied value) and it never reaches the app.

// ShareLinkDraft selects what a share link carries, built with NewShareLinkDraft and the Add and Set methods.
type ShareLinkDraft struct{ d vaultapp.ShareLinkDraft }

// NewShareLinkDraft starts a draft: the link expires after expiresHours (1 to 720) and opens at most maxViews times;
// urls and notes add the item's URLs and notes.
func NewShareLinkDraft(expiresHours, maxViews int, urls, notes bool) *ShareLinkDraft {
	return &ShareLinkDraft{d: vaultapp.ShareLinkDraft{FieldIDs: []string{}, URLs: urls, Notes: notes,
		ExpiresHours: expiresHours, MaxViews: maxViews}}
}

// AddField adds a field by its id (from Item.Fields of the revision shown).
func (d *ShareLinkDraft) AddField(fieldID string) { d.d.FieldIDs = append(d.d.FieldIDs, fieldID) }

// SetTitle sets the title the recipient sees ("" or no call: the item's title).
func (d *ShareLinkDraft) SetTitle(title string) { d.d.Title = &title }

// SetPassword protects the link with a password ("" or no call: none).
func (d *ShareLinkDraft) SetPassword(password string) { d.d.Password = &password }

// SetEmail makes the recipient confirm an address with a mailed code ("" or no call: none).
func (d *ShareLinkDraft) SetEmail(address string) { d.d.Email = given(address) }

// given returns nil for "".
func given(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// AllowPrivateKey confirms that a private SSH key may be shared.
func (d *ShareLinkDraft) AllowPrivateKey() { d.d.AllowPrivateKey = true }

// CreatedLink is a new share or request link: its id, expiry and the seconds after which the clipboard is cleared.
type CreatedLink struct {
	ID                 string
	ExpiresAt          string
	ClearsAfterSeconds int
}

// CreateShareLink shares parts of a live item through a link and puts the link on the clipboard.
func (x *App) CreateShareLink(itemID string, draft *ShareLinkDraft) (*CreatedLink, error) {
	if draft == nil {
		return nil, vaultapp.CodeInvalid
	}
	d := draft.d
	if d.Title != nil && *d.Title == "" {
		d.Title = nil
	}
	return createdLink(x.b.CreateShareLink(itemID, d))
}

func createdLink(c vaultapp.CreatedLink, err error) (*CreatedLink, error) {
	if err != nil {
		return nil, err
	}
	return &CreatedLink{ID: c.ID, ExpiresAt: c.ExpiresAt, ClearsAfterSeconds: c.ClearsAfterSeconds}, nil
}

// ShareLink is a share link of the account as the server reports it.
type ShareLink struct {
	ID        string
	State     string
	CreatedAt string
	ExpiresAt string
	MaxViews  int
	Views     int
	// LastViewAt is "" before the first view.
	LastViewAt string
	Failed     int
	// Email: the recipient confirms an address. CodesSent and CodeFailures count the mailed and the wrong codes.
	Email        bool
	CodesSent    int
	CodeFailures int
}

// ShareLinkList is a list of share links.
type ShareLinkList struct{ v []ShareLink }

// Len returns the number of links.
func (l *ShareLinkList) Len() int { return len(l.v) }

// Get returns link i, nil if i is out of range.
func (l *ShareLinkList) Get(i int) *ShareLink { return get(l.v, i) }

// ShareLinks lists the account's share links, newest first.
func (x *App) ShareLinks() (*ShareLinkList, error) {
	ls, err := x.b.ListShareLinks()
	if err != nil {
		return nil, err
	}
	out := make([]ShareLink, 0, len(ls))
	for _, l := range ls {
		out = append(out, ShareLink{ID: l.ID, State: l.State, CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt,
			MaxViews: l.MaxViews, Views: l.Views, LastViewAt: deref(l.LastViewAt), Failed: l.Failed, Email: l.Email,
			CodesSent: l.CodesSent, CodeFailures: l.CodeFailures})
	}
	return &ShareLinkList{v: out}, nil
}

// RevokeShareLink ends a share link at the server.
func (x *App) RevokeShareLink(id string) error { return x.b.RevokeShareLink(id) }
