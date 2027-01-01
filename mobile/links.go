package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Share links (OI-89, spec/08) as the desktop app creates them (internal/vaultapp links.go): chosen parts of an item,
// never a TOTP secret or a passkey, within the org policy of its vault (13 PO-6). The link of a new share carries its
// key: Go puts it on the clipboard (marked sensitive, cleared like a copied value) and it never reaches the app.

// CreateShareLink shares the parts of a live item that the draft (vaultapp.ShareLinkDraft) chooses and puts the link on the
// clipboard. The password of the link, "" for none, is an argument of its own: no secret of a link is in a document.
func (x *App) CreateShareLink(itemID, draft, password string) (string, error) {
	d, err := fromJSON[vaultapp.ShareLinkDraft](draft)
	if err != nil {
		return "", err
	}
	d.Password = &password
	return asJSON(x.b.CreateShareLink(itemID, d))
}

// ShareLinks lists the account's share links, newest first.
func (x *App) ShareLinks() (string, error) { return asJSON(x.b.ListShareLinks()) }

// RevokeShareLink ends a share link at the server.
func (x *App) RevokeShareLink(id string) error { return x.b.RevokeShareLink(id) }
