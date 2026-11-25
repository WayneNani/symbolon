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
	// SecurityKey is the security-key unlock (07 KS-9): the dedicated credential and the wrap of the platform
	// secret under K_unlock; absent when none is enrolled.
	SecurityKey *securityKeyRecord `cbor:"security_key,omitempty"`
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

// resetDirs creates the data directory tree of a new device and removes the client state and favourites a failed
// pairing left behind (there is no device record yet, so nothing of value is lost).
func (a *App) resetDirs() error {
	return errors.Join(os.RemoveAll(filepath.Join(a.cfg.Dir, dirSync)),
		os.RemoveAll(filepath.Join(a.cfg.Dir, fileFavorites)), os.RemoveAll(filepath.Join(a.cfg.Dir, fileSettings)), os.RemoveAll(filepath.Join(a.cfg.Dir, devicelayer.FileJournal)), os.RemoveAll(filepath.Join(a.cfg.Dir, sshlocal.FileSettings)),
		os.RemoveAll(filepath.Join(a.cfg.Dir, sshlocal.FileLog)), os.RemoveAll(filepath.Join(a.cfg.Dir, filePairings)),
		os.RemoveAll(filepath.Join(a.cfg.Dir, icons.CacheFile)), os.RemoveAll(filepath.Join(a.cfg.Dir, fileAutoType)),
		a.createDirs())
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
	if r.V != recordVersion {
		return nil, fmt.Errorf("%w: unknown device record version", account.ErrSaved)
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
	seed, err := crypto.Unwrap(k, "authority", ad, s.Local.AuthorityWrap)
	invariant(err)
	defer seed.Wipe()
	keys, err := crypto.AuthorityKeysFromSeed(seed)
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
	// AgentService (spec/23 §3.1): the account side of agent requests.
	sync.AgentTransport
}

// Connector is how the app reaches a server. NewClientConnector wires core/client; tests wire the memserver.
type Connector interface {
	// Anonymous returns a transport for the public pairing rendezvous.
	Anonymous(ctx context.Context, server string) (sync.Transport, error)
	// SignIn returns a session of account signed in by a registered authority (05 §17 SV-2).
	SignIn(ctx context.Context, server string, account, authority logs.ID, keys *crypto.AuthorityKeys) (Conn, error)
	// Resolve returns the account id of a handle.
	Resolve(ctx context.Context, server, handle string) (logs.ID, error)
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

func (c clientConnector) Resolve(ctx context.Context, server, handle string) (logs.ID, error) {
	cl, err := c.client(server)
	if err != nil {
		return logs.ID{}, err
	}
	return cl.ResolveAccount(ctx, handle)
}

// fetchAccountLog fetches the account log from genesis and validates it (LV, AL).
func fetchAccountLog(ctx context.Context, t sync.Transport, acct logs.ID) (*logs.AccountLog, error) {
	raw, err := t.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	if err != nil {
		return nil, err
	}
	entries := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		en, err := logs.Decode(b)
		if err != nil {
			return nil, err
		}
		entries = append(entries, en)
	}
	return logs.ReplayAccount(acct, entries)
}

// checkMark compares a freshly validated account log with the high-water mark of the persisted client state
// (FR-2, CS-10): a log that does not contain it is a rollback or a fork, found before anything is restored.
func (a *App) checkMark(sk crypto.Secret, holder logs.ID, l *logs.AccountLog) error {
	raw, err := a.syncStore().Load(sync.StateFile)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	st, err := sync.OpenState(sk, holder, raw)
	if err != nil {
		return err
	}
	if st.Logs.Account.Hash == (logs.Hash{}) {
		return nil
	}
	if err := l.Contains(st.Logs.Account); err != nil {
		return classify(err)
	}
	return nil
}

// classify maps the freshness errors of core/logs to those of core/sync (both stay in the chain).
func classify(err error) error {
	if errors.Is(err, logs.ErrRollback) {
		return fmt.Errorf("%w: %w", sync.ErrRollback, err)
	}
	return fmt.Errorf("%w: %w", sync.ErrFork, err)
}
