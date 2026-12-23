package vaultapp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/sshlocal"
)

// Local data of the desktop app (07 §2.4). One directory, mode 0700, files 0600 (sync.FileStore):
//
//	device      the device record (record): server, account, key store and store id, wrapped state key, sealed
//	            saved device (07 CS-11, CS-12)
//	favorites   the favourites, sealed under K_state (07 KS-8)
//	sync/state  the client state of core/sync under K_state (07 §3)
//	ssh-agent   the SSH agent's key settings of this device, sealed under K_state (07 CS-11, 09 SA-7)
//	ssh-log     the local signature log, sealed under K_state (07 CS-11, 09 SA-20)
//
// The platform secret is not in the directory: the key store keeps it (internal/keystore).
const (
	fileDevice    = "device"
	fileFavorites = "favorites"
	dirSync       = "sync"
	recordVersion = 1
	// recordVersionKeys is the record with security_keys (07 KS-9): written once a device holds a second key or
	// the key store "security-key"; never written back as version 1.
	recordVersionKeys = 2
)

// record is the device record. It holds no clear secret: the state key is wrapped under KEK_dev and the saved
// device is sealed under KEK_dev (CS-12). The authority id and the store id are in clear because KEK_dev is
// derived from the first and the platform secret is found by the second.
type record struct {
	V         uint64  `cbor:"v"`
	Server    string  `cbor:"server"`
	Handle    string  `cbor:"handle"`
	Account   logs.ID `cbor:"account"`
	Name      string  `cbor:"name"`
	Authority logs.ID `cbor:"authority"`
	KeyStore  string  `cbor:"key_store"`
	StoreID   string  `cbor:"store_id"`
	StateKey  []byte  `cbor:"state_key"`
	Saved     []byte  `cbor:"saved"`
	// SecurityKey is the one security key of a version 1 record (07 KS-9): the dedicated credential and the wrap
	// of the platform secret under K_unlock; absent when none is enrolled.
	SecurityKey *securityKeyRecord `cbor:"security_key,omitempty"`
	// SecurityKeys are the keys of a version 2 record (1…4 keys, at most 8 entries, KS-9).
	SecurityKeys []securityKeyRecord `cbor:"security_keys,omitempty"`
}

// errNoDevice: the data directory holds no device record.
var errNoDevice = errors.New("vaultapp: no device in this data directory")

func (a *App) files() sync.Store     { return sync.FileStore{Dir: a.cfg.Dir} }
func (a *App) syncStore() sync.Store { return sync.FileStore{Dir: filepath.Join(a.cfg.Dir, dirSync)} }

// createDirs makes the data directory tree with mode 0700.
func (a *App) createDirs() error {
	for _, d := range []string{a.cfg.Dir, filepath.Join(a.cfg.Dir, dirSync)} {
		if err := errors.Join(os.MkdirAll(d, 0o700), os.Chmod(d, 0o700)); err != nil { //nolint:gosec // G302: a directory needs its search bit
			return err
		}
	}
	return nil
}

// dataFiles are the files and directories of the data directory beside the device record.
func dataFiles() []string {
	return []string{dirSync, fileFavorites, fileKeyChecks, fileSettings, devicelayer.FileJournal, sshlocal.FileSettings,
		sshlocal.FileLog, filePairings, fileReleases, icons.CacheFile, fileAutoType, fileAlerts}
}

// resetDirs creates the data directory tree of a new device and removes the client state and favourites a failed
// pairing left behind (there is no device record yet, so nothing of value is lost).
func (a *App) resetDirs() error {
	var errs []error
	for _, name := range dataFiles() {
		errs = append(errs, os.RemoveAll(filepath.Join(a.cfg.Dir, name)))
	}
	return errors.Join(append(errs, a.createDirs())...)
}

func (a *App) loadRecord() (*record, error) {
	b, err := a.files().Load(fileDevice)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, errNoDevice
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%w: the device record does not decode", account.ErrSaved)
	}
	if r.V != recordVersion && r.V != recordVersionKeys {
		return nil, fmt.Errorf("%w: unknown device record version", account.ErrSaved)
	}
	if !r.validKeys() {
		return nil, fmt.Errorf("%w: the security keys of the device record are malformed", account.ErrSaved)
	}
	return &r, nil
}

func (a *App) saveRecord(r *record) error {
	b, _ := cbor.Marshal(r) // a struct of fixed types always encodes
	return a.files().Save(fileDevice, b)
}

// savedAD is the associated data of the sealed saved device (07 CS-2, CS-12), as in the CLI.
type savedAD struct {
	Holder  logs.ID `cbor:"holder"`
	File    string  `cbor:"file"`
	Counter uint64  `cbor:"counter"`
}

func sealSaved(k crypto.Secret, authority logs.ID, saved []byte) []byte {
	ad, _ := cbor.Marshal(savedAD{Holder: authority, File: fileDevice})
	ct, _ := crypto.CAEADSeal(k, "client-state", ad, saved) // a 32-byte key never fails
	return ct
}

func openSaved(k crypto.Secret, authority logs.ID, sealed []byte) (*account.Saved, error) {
	ad, _ := cbor.Marshal(savedAD{Holder: authority, File: fileDevice})
	pt, err := crypto.CAEADOpen(k, "client-state", ad, sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: the device state does not open with this platform secret", account.ErrSaved)
	}
	s, err := account.DecodeSaved(pt)
	if err != nil {
		return nil, err
	}
	if s.Authority != authority {
		return nil, account.ErrSaved
	}
	return s, nil
}

// authorityKeys unwraps the device authority seed (DV-1) for the server sign-in. The wrap is part of the saved
// device that just opened under the same KEK (CS-12), so it opens too.
func authorityKeys(k crypto.Secret, s *account.Saved) *crypto.AuthorityKeys {
	ad, _ := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{s.Authority})
	keys, err := crypto.UnwrapAuthority(k, "authority", ad, s.Local.AuthorityWrap)
	invariant(err)
	return keys
}

// Conn is a server session of the device: sync and attachments.
type Conn interface {
	sync.Transport
	sync.AttachmentTransport
	sync.PushTransport
	// CreateShareLink stores a share link of the account (spec/08 §5); mail is the sealed address of a link with
	// email confirmation (spec/18 §10), which the app does not create (OI-176): always nil.
	CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error
	// ListShareLinks returns the account's share links as the server reports them.
	ListShareLinks(ctx context.Context) ([]client.ShareLinkInfo, error)
	// RevokeShareLink ends a share link of the account at the server.
	RevokeShareLink(ctx context.Context, id logs.ID) error
	// CreateRequestLink stores a request link of the account (spec/18 §7).
	CreateRequestLink(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error
	// ListRequestLinks returns the account's request links as the server reports them.
	ListRequestLinks(ctx context.Context) ([]client.RequestLinkInfo, error)
	// RequestInbox returns the stored state of a request link and its pending submissions.
	RequestInbox(ctx context.Context, id logs.ID) ([]byte, []client.RequestSubmission, error)
	// DeleteRequestSubmission removes one pending submission.
	DeleteRequestSubmission(ctx context.Context, id logs.ID, seq uint32) error
	// RevokeRequestLink ends a request link of the account at the server.
	RevokeRequestLink(ctx context.Context, id logs.ID) error
	// RevokeAuthority revokes a removed authority at the server and ends its sessions (05 §6, RV-5).
	RevokeAuthority(ctx context.Context, authority logs.ID) error
	// RevokeCredential ends a login-only passkey at the server (05 RV-8).
	RevokeCredential(ctx context.Context, credentialID []byte) error
	// ListAuthorities lists what may sign in to the account according to the server (05 RV-8).
	sync.RegistrationTransport
	// EmergencyService (spec/12): the requests against the account, and their veto (EA-21, EA-22).
	sync.EmergencyTransport
	// AgentService (spec/23 §3.1): the account side of agent requests.
	sync.AgentTransport
	// AccessService (spec/15 §4): the access follow-ups of a vault admin (TG-6, BG-5, OI-151).
	sync.AccessTransport
	// TransparencyService (spec/20): tree head, leaves and consistency proofs.
	sync.TransparencyTransport
	// DeleteAccount deletes the account at the server with a request the device authority signs (05 §15.1 AD-1);
	// the blockers come back with client.ErrBlocked (AD-4).
	DeleteAccount(ctx context.Context, handle string) ([]client.DeletionBlocker, error)
}

// Connector is how the app reaches a server. NewClientConnector wires core/client; tests wire the memserver.
type Connector interface {
	// Anonymous returns a transport for the public pairing rendezvous.
	Anonymous(ctx context.Context, server string) (sync.Transport, error)
	// SignIn returns a session of account signed in by a registered authority (05 §17 SV-2).
	SignIn(ctx context.Context, server string, account, authority logs.ID, keys *crypto.AuthorityKeys) (Conn, error)
	// Resolve returns the account id of a handle.
	Resolve(ctx context.Context, server, handle string) (logs.ID, error)
	// CreateAccount creates the account of a genesis entry with an invite and returns the first device's session
	// (05 §1 step 6, SV-4).
	CreateAccount(ctx context.Context, server, invite, handle string, genesis *logs.Entry,
		keys *crypto.AuthorityKeys) (Conn, error)
	// RelyingParty returns the RP ID the server reports (02 RI-8), only to compare it with the user's;
	// client.ErrUnimplemented from a server too old to report it.
	RelyingParty(ctx context.Context, server string) (string, error)
}

// NewClientConnector returns the production connector over core/client (TLS only); rt replaces the HTTP transport
// (nil: the default).
func NewClientConnector(rt http.RoundTripper) Connector { return clientConnector{rt: rt} }

type clientConnector struct{ rt http.RoundTripper }

func (c clientConnector) client(server string) (*client.Client, error) {
	return client.New(client.Config{Server: server, RoundTripper: c.rt})
}

func (c clientConnector) Anonymous(_ context.Context, server string) (sync.Transport, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	return cl.Anonymous(), nil
}

func (c clientConnector) SignIn(ctx context.Context, server string, acct, authority logs.ID,
	keys *crypto.AuthorityKeys) (Conn, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	return cl.SignIn(ctx, acct, authority, keys)
}

func (c clientConnector) CreateAccount(ctx context.Context, server, invite, handle string, genesis *logs.Entry,
	keys *crypto.AuthorityKeys) (Conn, error) {
	cl, err := c.client(server)
	if err != nil {
		return nil, err
	}
	return cl.CreateAccount(ctx, invite, handle, genesis, keys)
}

func (c clientConnector) RelyingParty(ctx context.Context, server string) (string, error) {
	cl, err := c.client(server)
	if err != nil {
		return "", err
	}
	return cl.Anonymous().RelyingParty(ctx)
}

func (c clientConnector) Resolve(ctx context.Context, server, handle string) (logs.ID, error) {
	cl, err := c.client(server)
	if err != nil {
		return logs.ID{}, err
	}
	return cl.ResolveAccount(ctx, handle)
}
