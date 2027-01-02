package vaultapp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/core/webauthn"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Passkeys is the narrow surface of an App for the passkeys of websites (spec/29), for whoever passes on the requests of
// pages: the credential provider of the system or the browser extension. Find and Begin only look and never ask the user;
// a nil result means that this app has nothing to do with the request, and the caller steps aside without a word
// (PA-10). SignIn and PasskeyCreation.Save answer the page: the caller calls them only after the user confirmed this very
// request in the app (PA-4). Errors are a Code.
type Passkeys struct{ app *App }

// NewPasskeys returns the passkey surface of an App.
func NewPasskeys(a *App) *Passkeys { return &Passkeys{app: a} }

// PasskeyRequest is a request of a page.
type PasskeyRequest struct {
	// Options are the PublicKeyCredentialCreationOptionsJSON or PublicKeyCredentialRequestOptionsJSON of the page.
	Options []byte
	// Origin is the https origin as the browser or the system names it, never the page (PA-7).
	Origin string
	// ClientDataHash is the hash of the client data that a browser built, which then checked the RP ID as well (PA-8). Without
	// it the app builds the client data and checks the RP ID.
	ClientDataHash []byte
}

// site checks the origin with the RP ID of the options.
func (r PasskeyRequest) site(rpID string) (webauthn.Site, error) {
	s, err := webauthn.NewSite(r.Origin, rpID)
	if err != nil {
		return s, err
	}
	if r.ClientDataHash != nil {
		return s, nil
	}
	return s, s.CheckRPID()
}

func (r PasskeyRequest) clientData(build func(webauthn.Site) webauthn.ClientData, s webauthn.Site) (webauthn.ClientData, error) {
	if r.ClientDataHash == nil {
		return build(s), nil
	}
	return webauthn.HashedClientData(r.ClientDataHash)
}

// PasskeySite is what every question about a passkey shows, and how the app asks.
type PasskeySite struct {
	RPID string `json:"rpId"`
	// Host is the host of the page, with a port that the origin names; the question shows it too if it differs from RPID.
	Host string `json:"host"`
	// Verify is what asks for the user before the answer: the kind of the key store ("android-keystore", "secure-enclave",
	// "tpm2" with a PIN), "security-key" with a PIN, or "" when the click is enough.
	Verify string `json:"verify"`
	// Unverifiable: the page insists on a check of the user that this device cannot make. The question says so; there is no
	// answer (PA-5).
	Unverifiable bool `json:"unverifiable"`
}

// passkeySite decides how the app asks (PA-5). The phone asks always: it is the same finger, and nobody signs in with an
// unlocked phone they found.
func (s *session) passkeySite(w webauthn.Site, verification string) PasskeySite {
	p := PasskeySite{RPID: w.RPID, Host: strings.TrimPrefix(w.Origin, "https://")}
	by := s.rec.verifier()
	if verification == webauthn.Discouraged && by != keystore.KindAndroid {
		return p
	}
	p.Verify = by
	p.Unverifiable = by == "" && verification == webauthn.Required
	return p
}

// verifier is what on this device can verify the user for one request (PA-5): the key store if it asks each time, else a
// security key, else "".
func (r *record) verifier() string {
	if keystore.Verifies(r.KeyStore) {
		return r.KeyStore
	}
	if len(r.SecurityKeys) > 0 {
		return keyStoreKeys
	}
	return ""
}

// verify asks for the user if p says so, and reports whether what answered verified them: the only source of UV (PA-5).
func (a *App) verify(ctx context.Context, p PasskeySite, pin string) (bool, error) {
	if p.Unverifiable {
		return false, CodeInvalid
	}
	if p.Verify == "" {
		return false, nil
	}
	return a.present(ctx, pin, true)
}

// PasskeyOffer are the passkeys that answer a sign-in. With more than one the user picks; nothing is preselected (PA-12).
type PasskeyOffer struct {
	PasskeySite
	Choices []PasskeyChoice `json:"choices"`
}

// PasskeyChoice is a passkey of a vault.
type PasskeyChoice struct {
	ItemID       string `json:"itemId"`
	CredentialID string `json:"credentialId"`
	Account      string `json:"account"`
	Title        string `json:"title"`
	Vault        string `json:"vault"`
	// Foreign: others can write in the vault, or another account wrote the item last, also one without access by now. The
	// passkey may belong to somebody else's account (PA-11).
	Foreign bool `json:"foreign"`
}

// passkeys returns the live items with a passkey for rpID that match. The passkeys of the account itself are none (PA-1).
func (s *session) passkeys(rpID string, match func(*items.Passkey) bool) []*entry {
	if rpID == s.eng.RPID() {
		return nil
	}
	return slices.DeleteFunc(s.releasable(), func(e *entry) bool {
		k := e.plain.Passkey
		return k == nil || inTrash(e) || k.RPID != rpID || !match(k)
	})
}

// among matches the passkeys with one of these credential ids.
func among(ids [][]byte) func(*items.Passkey) bool {
	return func(k *items.Passkey) bool {
		return slices.ContainsFunc(ids, func(id []byte) bool { return bytes.Equal(id, k.CredentialID) })
	}
}

// allowed matches the passkeys that a page admits: every one if it names none.
func allowed(ids [][]byte) func(*items.Passkey) bool {
	if len(ids) == 0 {
		return func(*items.Passkey) bool { return true }
	}
	return among(ids)
}

// choices are the passkeys as the user sees them: those that are not Foreign first (PA-12), then by title. A passkey that
// somebody put there who has lost the access is not Foreign any more once the user changed the item.
func (s *session) choices(rpID string, match func(*items.Passkey) bool) []PasskeyChoice {
	var out []PasskeyChoice
	own := s.d.Log().Account()
	for _, e := range s.passkeys(rpID, match) {
		out = append(out, PasskeyChoice{ItemID: itemID(e.key), CredentialID: credentialID(e.plain.Passkey),
			Account: text.Display(e.plain.Passkey.UserName), Title: text.Display(e.plain.Title),
			Vault: text.Display(s.vaultOf(e).name), Foreign: s.othersWrite(e.vault) || logs.ID(e.rev.Header.Author.Account) != own})
	}
	slices.SortFunc(out, func(x, y PasskeyChoice) int {
		return cmp.Or(ownFirst(x.Foreign, y.Foreign), byTitle(x.Title, y.Title), cmp.Compare(x.ItemID, y.ItemID))
	})
	return out
}

func credentialID(k *items.Passkey) string {
	return base64.RawURLEncoding.EncodeToString(k.CredentialID)
}

// othersWrite reports whether somebody else can write in a vault.
func (s *session) othersWrite(vault logs.ID) bool {
	l, own := s.eng.VaultLog(vault), s.d.Log().Account()
	return slices.ContainsFunc(l.Principals(), func(p *logs.VaultPrincipal) bool {
		return p.ID != own && l.CanWrite(p.ID, l.Head()) == nil
	})
}

// Find returns the passkeys for the options of a sign-in, or nil. The caller falls back to the system or the browser then.
func (p *Passkeys) Find(r PasskeyRequest) (*PasskeyOffer, error) {
	q, site, err := r.assertion()
	if err != nil {
		return nil, nil
	}
	o, err := with(p.app, func(s *session) (*PasskeyOffer, error) {
		choices := s.choices(site.RPID, allowed(q.Allow))
		if len(choices) == 0 {
			return nil, nil
		}
		return &PasskeyOffer{PasskeySite: s.passkeySite(site, q.Verification), Choices: choices}, nil
	})
	if err != nil {
		return nil, codeOf(err)
	}
	return o, nil
}

func (r PasskeyRequest) assertion() (*webauthn.Request, webauthn.Site, error) {
	q, err := webauthn.ParseRequest(r.Options)
	if err != nil {
		return nil, webauthn.Site{}, err
	}
	site, err := r.site(q.RPID)
	return q, site, err
}

func ownFirst(x, y bool) int {
	switch {
	case x == y:
		return 0
	case x:
		return 1
	}
	return -1
}

func byTitle(x, y string) int { return cmp.Compare(strings.ToLower(x), strings.ToLower(y)) }

// SignIn answers a sign-in with the passkey that the user confirmed, and returns the AuthenticationResponseJSON. It works on
// what the device holds, also without the server, and writes nothing (PA-6). pin is that of PasskeySite.Verify. CodeNotFound: the
// item, its passkey or its vault changed since Find.
func (p *Passkeys) SignIn(ctx context.Context, r PasskeyRequest, itemID, credentialID, pin string) (string, error) {
	p.app.touch()
	out, err := p.signIn(ctx, r, itemID, credentialID, pin)
	if err != nil {
		return "", codeOf(err)
	}
	return string(out), nil
}

func (p *Passkeys) signIn(ctx context.Context, r PasskeyRequest, id, credential, pin string) ([]byte, error) {
	q, site, err := r.assertion()
	if err != nil {
		return nil, CodeInvalid
	}
	cd, err := r.clientData(q.ClientData, site)
	if err != nil {
		return nil, CodeInvalid
	}
	picked := func(s *session) (*entry, error) {
		for _, e := range s.passkeys(site.RPID, allowed(q.Allow)) {
			if itemID(e.key) != id {
				continue
			}
			if credentialID(e.plain.Passkey) == credential {
				return e, nil
			}
		}
		return nil, CodeNotFound
	}
	how, err := with(p.app, func(s *session) (PasskeySite, error) {
		_, err := picked(s) // before the user is asked
		return s.passkeySite(site, q.Verification), err
	})
	if err != nil {
		return nil, err
	}
	var verified bool
	return stillOpen(p.app, ctx, func() (err error) {
		verified, err = p.app.verify(ctx, how, pin)
		return err
	}, func(_ context.Context, s *session) ([]byte, error) {
		e, err := picked(s)
		if err != nil {
			return nil, err
		}
		s.touchRecent(e.key)
		return webauthn.Sign(cd, e.plain.Passkey, verified, p.app.now())
	})
}

// PasskeyCreation is a passkey that a page wants to have made. Until the user confirms it is only a question. The key comes into
// being with the first Save, and is wiped when it is saved, on Close, when another one is saved and when the app locks.
type PasskeyCreation struct {
	Offer PasskeyCreationOffer

	app     *App
	options *webauthn.Creation
	site    webauthn.Site
	client  webauthn.ClientData
	target  autofill.Target
	storing atomic.Bool // Save asked the user and writes now

	// The rest is guarded by App.mu.
	passkey  *items.Passkey // from the first attempt to save on
	public   []byte
	item     logs.ID  // of a new item, the same in every attempt
	tried    *logs.ID // the vault of an attempt that may have been saved all the same
	verified bool     // the user was verified for this request; valid until it ends (PA-5)
	ended    bool
}

// PasskeyCreationOffer is the question about a new passkey.
type PasskeyCreationOffer struct {
	PasskeySite
	Account string `json:"account"`
	// Excluded: the page knows the passkey Existing and wants no second one. The user is told, and only then the page
	// (PA-10); there is nothing to save.
	Excluded bool `json:"excluded"`
	// Existing is a passkey of the same account at the page, or null. A new one does not replace it (PA-9).
	Existing *PasskeyChoice `json:"existing"`
	// Items are the logins of the page without a passkey, Vaults the vaults for a new item, the personal one first.
	Items  []PasskeyTarget `json:"items"`
	Vaults []PasskeyTarget `json:"vaults"`
}

// PasskeyTarget is a place for a new passkey.
type PasskeyTarget struct {
	// ID is that of the item or the vault, for Save.
	ID       string `json:"id"`
	Title    string `json:"title"` // of the item, "" for a vault
	Username string `json:"username"`
	Vault    string `json:"vault"`
	// Shared: every reader of the vault can sign in with the passkey (PA-11).
	Shared bool `json:"shared"`
	// Suggested: the login has the user name of the page, and nobody else reads its vault (PA-11).
	Suggested bool `json:"suggested"`
}

// SavedPasskey is a passkey that the server accepted.
type SavedPasskey struct {
	// ItemID is the item that holds it, for Bindings.RemovePasskey if the page is gone meanwhile (PA-9).
	ItemID string `json:"itemId"`
	// Response is the RegistrationResponseJSON for the page.
	Response string `json:"response"`
}

// Begin returns the question for the options of a registration, or nil.
func (p *Passkeys) Begin(r PasskeyRequest) (*PasskeyCreation, error) {
	o, err := webauthn.ParseCreation(r.Options)
	if err != nil {
		return nil, nil
	}
	site, err := r.site(o.RPID)
	if err != nil {
		return nil, nil
	}
	cd, err := r.clientData(o.ClientData, site)
	if err != nil {
		return nil, nil
	}
	c := &PasskeyCreation{app: p.app, options: o, site: site, client: cd, item: logs.NewID()}
	c.target, _ = autofill.Web(site.Origin) // the zero target matches nothing
	ours, err := with(p.app, func(s *session) (bool, error) {
		c.Offer = s.creationOffer(c)
		return site.RPID != s.eng.RPID() && (c.Offer.Excluded || len(c.Offer.Vaults) > 0), nil
	})
	if err != nil {
		return nil, codeOf(err)
	}
	if !ours {
		return nil, nil
	}
	return c, nil
}

func (s *session) creationOffer(c *PasskeyCreation) PasskeyCreationOffer {
	o := PasskeyCreationOffer{PasskeySite: s.passkeySite(c.site, c.options.Verification), Account: text.Display(c.options.UserName),
		Items: []PasskeyTarget{}, Vaults: []PasskeyTarget{}}
	if held := s.choices(c.site.RPID, among(c.options.Exclude)); len(held) > 0 {
		o.Existing, o.Excluded = &held[0], true
	} else if held = s.choices(c.site.RPID, c.sameAccount); len(held) > 0 {
		o.Existing = &held[0]
	}
	for _, e := range s.releasable() {
		v := s.vaultOf(e)
		if !c.fits(e) || !v.writable {
			continue
		}
		name, shared := firstField(e.plain, items.KindUsername), v.members > 1
		o.Items = append(o.Items, PasskeyTarget{ID: itemID(e.key), Title: text.Display(title(e)), Username: text.Display(name),
			Vault: text.Display(v.name), Shared: shared, Suggested: !shared && name != "" && strings.EqualFold(name, c.options.UserName)})
	}
	slices.SortFunc(o.Items, func(x, y PasskeyTarget) int {
		return cmp.Or(ownFirst(x.Shared, y.Shared), byTitle(x.Title, y.Title), cmp.Compare(x.ID, y.ID))
	})
	for _, v := range s.usable() {
		if v.writable {
			o.Vaults = append(o.Vaults, PasskeyTarget{ID: v.id.String(), Vault: text.Display(v.name), Shared: v.members > 1})
		}
	}
	return o
}

func (c *PasskeyCreation) sameAccount(k *items.Passkey) bool {
	return bytes.Equal(k.UserHandle, c.options.UserHandle)
}

// fits reports whether e is a live login of the page without a passkey.
func (c *PasskeyCreation) fits(e *entry) bool { return fillable(e, c.target) && e.plain.Passkey == nil }

// Save makes the passkey, stores it in target, an item or a vault of the offer, and returns the answer for the page once the
// server has it (PA-9). After an error the question stays open and Save may be called again, also with another target: it
// first looks whether an earlier attempt arrived after all, and does not ask for the user again. CodeNotFound: the target
// changed since Begin. CodeCancelled: the question has ended. CodeLocked: the app locked, and the passkey may be saved all the
// same.
func (c *PasskeyCreation) Save(ctx context.Context, target, pin string) (SavedPasskey, error) {
	c.app.touch()
	how, err := with(c.app, func(s *session) (PasskeySite, error) {
		if c.ended {
			return PasskeySite{}, CodeCancelled
		}
		if c.Offer.Excluded {
			return PasskeySite{}, CodeInvalid
		}
		if c.tried == nil { // else the target may have it already, which save finds out
			if _, err := c.place(s, target); err != nil { // before the user is asked
				return PasskeySite{}, err
			}
		}
		if c.verified {
			return PasskeySite{}, nil
		}
		return s.passkeySite(c.site, c.options.Verification), nil
	})
	if err != nil {
		return SavedPasskey{}, codeOf(err)
	}
	var verified bool
	r, err := stillOpen(c.app, ctx, func() (err error) {
		verified, err = c.app.verify(ctx, how, pin)
		return err
	}, func(ctx context.Context, s *session) (SavedPasskey, error) {
		c.storing.Store(true)
		defer c.storing.Store(false)
		if c.ended {
			return SavedPasskey{}, CodeCancelled
		}
		if err := ctx.Err(); err != nil { // the caller gave up before anything was written
			return SavedPasskey{}, err
		}
		if c.app.creation != c {
			c.app.dropCreationLocked()
			c.app.creation = c
		}
		c.verified = c.verified || verified
		return c.save(ctx, s, target)
	})
	if err != nil {
		return SavedPasskey{}, codeOf(err)
	}
	return r, nil
}

// afterSave reports whether an attempt to save may have arrived although Save failed, and whether the user was verified, so that
// another attempt asks no more.
func (c *PasskeyCreation) afterSave() (maybeSaved, verified bool) {
	c.app.mu.Lock()
	defer c.app.mu.Unlock()
	return c.tried != nil, c.verified
}

// place returns where target puts the passkey.
func (c *PasskeyCreation) place(s *session, target string) (key, error) {
	vault, isVault := parseID(target)
	k := key{vault: vault, item: c.item}
	if !isVault {
		e, err := s.releasableItem(target)
		if err != nil {
			return key{}, err
		}
		if !c.fits(e) {
			return key{}, errChanged
		}
		k = e.key
	}
	v, ok := s.vault(k.vault)
	if !ok {
		return key{}, CodeNotFound
	}
	if !v.writable {
		return key{}, s.readOnly()
	}
	return k, nil
}

func (c *PasskeyCreation) save(ctx context.Context, s *session, target string) (SavedPasskey, error) {
	if c.tried != nil {
		if err := s.layer().SyncVault(ctx, *c.tried); err != nil {
			return SavedPasskey{}, err
		}
		s.rebuild(s.vaults)
		if found := s.passkeys(c.site.RPID, among([][]byte{c.passkey.CredentialID})); len(found) > 0 {
			return c.done(found[0].key), nil
		}
	}
	k, err := c.place(s, target)
	if err != nil {
		return SavedPasskey{}, err
	}
	if c.passkey == nil {
		c.passkey = &items.Passkey{CredentialID: make([]byte, webauthn.IDSize), RPID: c.site.RPID, UserHandle: c.options.UserHandle,
			UserName: c.options.UserName}
		_, _ = rand.Read(c.passkey.CredentialID) // never fails
		c.passkey.PrivateKey, c.public = crypto.GeneratePasskey()
	}
	c.tried = &k.vault
	err = s.write(ctx, k.vault, k.item, c.build)
	if errors.Is(err, devicelayer.ErrWriteLost) {
		c.tried = nil // nothing arrived there, and another vault may still take it
	}
	if stored(err) != nil {
		return SavedPasskey{}, err
	}
	return c.done(k), nil
}

// build adds the passkey to the item, or makes a new one. An item with another passkey keeps it (PA-9).
func (c *PasskeyCreation) build(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
	if cur == nil {
		p := &items.Plain{Type: items.TypeLogin, Title: c.site.RPID, URLs: []string{c.site.Origin}, Passkey: c.passkey}
		if c.passkey.UserName != "" {
			p.Fields = []items.Field{{Kind: items.KindUsername, Value: c.passkey.UserName}}
		}
		return p, nil
	}
	p, err := nextOf(k, cur, noAttachment)
	if err != nil {
		return nil, err
	}
	if p.Type != items.TypeLogin || p.InTrash() {
		return nil, errChanged
	}
	if p.Passkey != nil {
		return nil, errChanged
	}
	p.Passkey = c.passkey
	return p, nil
}

// done ends the creation with the answer for the page.
func (c *PasskeyCreation) done(k key) SavedPasskey {
	r := SavedPasskey{ItemID: itemID(k),
		Response: string(c.options.Response(c.client, c.site.RPID, c.passkey.CredentialID, c.public, c.verified))}
	c.app.dropCreationLocked()
	return r
}

// Close ends the question without an answer. A passkey that was saved stays.
func (c *PasskeyCreation) Close() {
	c.app.mu.Lock()
	defer c.app.mu.Unlock()
	c.ended = true
	if c.app.creation == c {
		c.app.dropCreationLocked()
	}
}

// dropCreationLocked ends the creation that has a key and wipes it; a.mu is held.
func (a *App) dropCreationLocked() {
	c := a.creation
	if c == nil {
		return
	}
	if c.passkey != nil {
		crypto.Secret(c.passkey.PrivateKey).Wipe()
	}
	c.ended, a.creation = true, nil
}

// removePasskey writes a revision of a live item without its passkey. The older revisions keep it (04 HI-8).
func (s *session) removePasskey(ctx context.Context, id string) error {
	e, err := s.releasableItem(id)
	if err != nil {
		return err
	}
	shown := e.plain.Passkey
	if shown == nil {
		return CodeNotFound
	}
	return s.write(ctx, e.vault, e.item, withoutPasskey(shown))
}

// withoutPasskey removes the passkey that the user saw, and no other.
func withoutPasskey(shown *items.Passkey) devicelayer.Build {
	return func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		if p.Passkey == nil || !bytes.Equal(p.Passkey.CredentialID, shown.CredentialID) {
			return nil, errChanged
		}
		p.Passkey = nil
		return p, nil
	}
}
