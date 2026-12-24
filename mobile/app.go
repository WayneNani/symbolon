package mobile

import (
	"path/filepath"

	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Error codes: the message of every error the surface returns (the codes of vaultapp.Code; codes_test.go).
const (
	CodeLocked       = "locked"
	CodeNotFound     = "not-found"
	CodeIntegrity    = "integrity"
	CodeInvalid      = "invalid"
	CodeUnavailable  = "unavailable"
	CodeCancelled    = "cancelled"
	CodeUnlockFailed = "unlock-failed"
	CodeWithheld     = "withheld"
	CodeQuota        = "quota"
	CodeUpdate       = "update"
	// CodeChanged: the agent request under the id is not the one shown; nothing was decided (DecideAgent).
	CodeChanged = "changed"
	// CodeNoPairingWindow: no device of the account opened "add device", so the server refused this device's pairing
	// request (05 PR-11; StartPairing).
	CodeNoPairingWindow = "no-pairing-window"
	// CodeStateMissing: the client state of this device is gone (07 CS-23): Unlock changes nothing until a copy is
	// restored or the user chose StartNewState.
	CodeStateMissing = "state-missing"
	// CodeStateChanged: another process changed the client state (07 CS-4a); nothing was done, and the call works again.
	CodeStateChanged = "state-changed"
	// CodeStorageFull: the storage quota of the vault or the account at the server is used up.
	CodeStorageFull = "storage-full"
	// CodeNotStored: the server acknowledged a change and then did not serve it (04 SY-9): it is not in effect.
	CodeNotStored = "not-stored"
	// CodeServerUpdate: the server is too old for a removal, a new vault key or a release (04 HD-12); it was not done.
	CodeServerUpdate = "server-update"
	// CodeContested: another member's device kept changing the vault meanwhile (05 RV-9): run it again.
	CodeContested = "contested"
	// CodeBrokenHeads: the item changes that the server serves for the vault do not validate (04 HD-12).
	CodeBrokenHeads = "broken-heads"
	// CodeWriteLost: the account may not write in the vault any more; nothing was saved. The app keeps the input and
	// offers SaveToPersonal.
	CodeWriteLost = "write-lost"
	// CodeSavedUnread: the change is saved, but the server did not serve it back yet. The app closes the editor and must not
	// offer to save it again.
	CodeSavedUnread = "saved-unread"
	// CodeVaultStopped: the vault contradicts its log (04 HD-11), so nothing is released from it.
	CodeVaultStopped = "vault-stopped"
	// CodeKeyPending: the new vault key after a removal has not arrived yet; nothing was saved, try again.
	CodeKeyPending = "key-pending"
	// CodeVaultBusy: other devices changed the vault during every attempt; nothing was saved, try again.
	CodeVaultBusy = "vault-busy"
	// CodeNoCopies: the policy of the vault's org allows no copies into another vault (SaveToPersonal).
	CodeNoCopies = "no-copies"
	CodeUnknown  = "unknown"
)

// Lock states.
const (
	StateLocked   = "locked"
	StateUnlocked = "unlocked"
)

// App is one installation of the mobile app: one device, its lock state and the narrow calls. It is safe for
// concurrent use; calls are serialised inside.
type App struct {
	b  *vaultapp.Bindings
	af *vaultapp.Autofill
	m  *vaultapp.Mobile
	a  *vaultapp.App
	q  *questions
}

// Open returns the App of the data directory dir (an absolute path in the app's private storage, excluded from
// backups). keys and clip are required; urls and listener may be nil.
func Open(dir string, keys KeyStore, clip Clipboard, urls URLOpener, listener LockListener) (*App, error) {
	return open(dir, keys, clip, urls, listener, vaultapp.NewClientConnector(nil), nil)
}

// open is Open with the connector and clock of the tests.
func open(dir string, keys KeyStore, clip Clipboard, urls URLOpener, listener LockListener,
	net vaultapp.Connector, clock vaultapp.Clock) (*App, error) {
	if !filepath.IsAbs(dir) {
		return nil, vaultapp.CodeInvalid
	}
	if keys == nil {
		return nil, vaultapp.CodeInvalid
	}
	if clip == nil {
		return nil, vaultapp.CodeInvalid
	}
	cfg := vaultapp.Config{Dir: dir, Store: keyStore{keys}, Net: net, Clock: clock, Clipboard: clipboard{clip},
		Desktop: opener{urls}, Platform: "android", Storage: logs.StorageSoftware, IdP: idpConfig}
	if keys.Hardware() {
		cfg.Storage = logs.StorageHardware
	}
	if listener != nil {
		cfg.OnLock = listener.LockChanged
	}
	q := &questions{}
	cfg.OnBrokenChain = q.changed
	a := vaultapp.New(cfg)
	return &App{b: vaultapp.NewBindings(a), af: vaultapp.NewAutofill(a), m: vaultapp.NewMobile(a), a: a, q: q}, nil
}

// idpConfig reaches the IdPs of the login (idp.go): the zero value (the system roots, no redirects, 10 s per
// request, the system clock) in the app; the tests set the fake IdP's client.
var idpConfig idpflow.Config

// opener adapts a URLOpener that may be nil.
type opener struct{ u URLOpener }

func (o opener) OpenURL(url string) error {
	if o.u == nil {
		return vaultapp.CodeUnavailable
	}
	return o.u.OpenURL(url)
}

// Setup reports whether this installation holds a device.
func (x *App) Setup() (*Setup, error) {
	s, err := x.b.GetSetup()
	if err != nil {
		return nil, err
	}
	return &Setup{Kind: s.Kind, KeyStore: deref(s.KeyStore), Code: deref(s.Code)}, nil
}

// LockState returns StateLocked or StateUnlocked.
func (x *App) LockState() string { return x.a.LockState() }

// Unlock reads the platform secret (the KeyStore asks the user), signs in, checks the account log against the
// persisted high-water mark and syncs (07 KS-2). When the server is unreachable or serves a fork, it opens read-only
// on the device's own validated copy (07 CS-18, SyncStatus.LocalCopy); the next sync tries the server again.
func (x *App) Unlock() error { return x.b.Unlock() }

// Lock drops every key and decrypted value and clears a copied value (07 KS-5).
func (x *App) Lock() { x.a.Lock() }

// StartPairing creates the platform secret (the KeyStore asks the user), starts pairing this installation as a
// new device of the account handle at server (an https origin) and returns the pairing code (130 bits, 05 §3) the
// user types on a device of the account.
func (x *App) StartPairing(server, handle, deviceName string) (string, error) {
	c, err := x.b.StartPairing(vaultapp.PairingRequest{Server: server, Handle: handle, DeviceName: deviceName})
	return c.Code, err
}

// AwaitPairing waits until the other device approved the code, then finishes the pairing and unlocks. It returns
// CodeCancelled after CancelPairing or when nobody approves within ten minutes.
func (x *App) AwaitPairing() error { return x.b.AwaitPairing() }

// CancelPairing stops a pairing.
func (x *App) CancelPairing() error { return x.b.CancelPairing() }

// SyncStatus reports the last sync.
func (x *App) SyncStatus() (*SyncStatus, error) {
	s, err := x.b.GetSyncStatus()
	if err != nil {
		return nil, err
	}
	return syncStatus(s), nil
}

// SyncNow syncs and reports the outcome.
func (x *App) SyncNow() (*SyncStatus, error) {
	s, err := x.b.SyncNow()
	if err != nil {
		return nil, err
	}
	return syncStatus(s), nil
}

// Overview counts the items and lists the vaults.
func (x *App) Overview() (*Overview, error) {
	o, err := x.b.GetOverview()
	if err != nil {
		return nil, err
	}
	return overview(o), nil
}

// ListItems lists the live items of a scope ("all", "favorites", "recent" or "vault" with vaultID) whose title,
// user name, URLs or tags contain text (case-insensitive), filtered by type ("" or "all" for every type,
// "passkey" for items with a passkey).
func (x *App) ListItems(scope, vaultID, text, filter string) (*ItemList, error) {
	l, err := x.b.ListItems(vaultapp.ListQuery{Scope: vaultapp.ListScope{Kind: scope, VaultID: vaultID},
		Text: text, Filter: filter})
	if err != nil {
		return nil, err
	}
	return itemList(l), nil
}

// Item returns one live item without concealed values.
func (x *App) Item(itemID string) (*Item, error) {
	d, err := x.b.GetItem(itemID)
	if err != nil {
		return nil, err
	}
	return item(d), nil
}

// RevealField returns the value of one field, on an explicit user action.
func (x *App) RevealField(itemID, fieldID string) (string, error) {
	return x.b.RevealField(itemID, fieldID)
}

// CopyField copies one field value to the clipboard (marked sensitive) and returns the seconds after which it is
// cleared.
func (x *App) CopyField(itemID, fieldID string) (int, error) {
	r, err := x.b.CopyField(itemID, fieldID)
	return r.ClearsAfterSeconds, err
}

// TotpCode returns the current TOTP code of an item (never its seed).
func (x *App) TotpCode(itemID string) (*TotpCode, error) {
	c, err := x.b.GetTotpCode(itemID)
	if err != nil {
		return nil, err
	}
	return &TotpCode{Code: c.Code, Period: int64(c.Period), ValidUntil: c.ValidUntil}, nil //nolint:gosec // G115: at most 300
}

// CopyTotpCode copies the current TOTP code and returns the seconds after which it is cleared.
func (x *App) CopyTotpCode(itemID string) (int, error) {
	r, err := x.b.CopyTotpCode(itemID)
	return r.ClearsAfterSeconds, err
}

// OpenURL opens URL index of an item in the browser (http and https only, IT-8).
func (x *App) OpenURL(itemID string, index int) error { return x.b.OpenUrl(itemID, index) }

// SetFavorite marks or unmarks a favourite (device-local, 07 KS-8).
func (x *App) SetFavorite(itemID string, favorite bool) error {
	return x.b.SetFavorite(itemID, favorite)
}

// AutofillCandidates returns the logins that match the target of an autofill request (spec 04 §1.2): exactly one
// of webOrigin (scheme://host[:port], only for a browser the app trusts, AF-2) and appID (the requesting app's
// package name) is set. The result has ids, titles and user names only (AF-6).
func (x *App) AutofillCandidates(webOrigin, appID string) (*CandidateList, error) {
	t, err := targetOf(webOrigin, appID)
	if err != nil {
		return nil, err
	}
	cs, err := x.af.Candidates(t)
	if err != nil {
		return nil, err
	}
	out := make([]Candidate, 0, len(cs))
	for _, c := range cs {
		out = append(out, Candidate(c))
	}
	return &CandidateList{v: out}, nil
}

// AutofillLogin returns user name and password of the login the user picked, after checking that it matches the
// same target again (AF-6); a login that does not match is CodeNotFound.
func (x *App) AutofillLogin(itemID, webOrigin, appID string) (*Login, error) {
	t, err := targetOf(webOrigin, appID)
	if err != nil {
		return nil, err
	}
	l, err := x.af.Login(itemID, t)
	if err != nil {
		return nil, err
	}
	return &Login{Username: l.Username, Password: l.Password}, nil
}

// targetOf parses the target of a request: exactly one of webOrigin and appID (AF-1).
func targetOf(webOrigin, appID string) (autofill.Target, error) {
	if webOrigin == "" {
		return check(autofill.App(appID))
	}
	if appID != "" {
		return autofill.Target{}, vaultapp.CodeInvalid
	}
	return check(autofill.Web(webOrigin))
}

func check(t autofill.Target, err error) (autofill.Target, error) {
	if err != nil {
		return autofill.Target{}, vaultapp.CodeInvalid
	}
	return t, nil
}
