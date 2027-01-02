package vaultapp

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	stdsync "sync"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/attestation"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Lock states of the contract.
const (
	Locked   = "locked"
	Unlocked = "unlocked"
)

// Defaults of Config.
const (
	DefaultIdleTimeout      = 5 * time.Minute
	DefaultClipboardTimeout = 30 * time.Second
	// pairingTimeout bounds the wait for the other device (as the CLI's rendezvous timeout).
	pairingTimeout = 10 * time.Minute
	pollInterval   = 2 * time.Second
	// syncEvery is the time after a sync until the app syncs by itself while it is unlocked. Without news that is one
	// request (04 SY-11).
	syncEvery = time.Minute
)

// Config configures an App.
type Config struct {
	// Dir is the data directory of the app (07 §2.4).
	Dir string
	// Store keeps the platform secret; nil means no usable key store (setup is refused, KS-6).
	Store keystore.Store
	// TPM is the key store that opens with a PIN (07 KS-25); nil means the app offers none.
	TPM keystore.PINStore
	// Net reaches the server.
	Net Connector
	// Clock is the time source; nil means SystemClock.
	Clock Clock
	// BrowserSetup is the command that connects the browsers of this computer to the app (spec/14 BX-32), "" for none.
	BrowserSetup string
	// Clipboard is the system clipboard.
	Clipboard Clipboard
	// Desktop opens URLs (and file dialogs, attachments.go).
	Desktop Desktop
	// Dialogs shows the native file dialogs for attachments.
	Dialogs Dialogs
	// OnLock is called after every change of the lock state, including the idle lock. It must not call back into
	// the App synchronously.
	OnLock func(state string)
	// OnSynced is called when a sync ended that the UI did not ask for: the first one of an unlock, whose items the app showed
	// from the device's own copy until then (early.go), one for a ping and the one every syncEvery: with "" when the app stays
	// open (SyncStatus says how the sync went), or with the code of the failure that locked it again. nil: an unlock returns
	// after its first sync, and the app syncs only when it is asked to. It must not call back into the App synchronously.
	OnSynced func(code string)
	// IdleTimeout locks the app after this long without a call from the UI; 0 means DefaultIdleTimeout.
	IdleTimeout time.Duration
	// ClipboardTimeout clears copied values after this long; 0 means DefaultClipboardTimeout.
	ClipboardTimeout time.Duration
	// Platform is "linux", "mac", "windows" or "android".
	Platform string
	// AgentSocket is the socket path of the SSH agent (spec/09 SA-10, AP 2.12); "" means the app runs no agent.
	AgentSocket string
	// OnSSH is called when the state of the SSH agent's dialog changes: attention is true when the agent needs the
	// user (a confirmation dialog opened, a sign request waits for the unlock) and false when that dialog closed or
	// the unlock ended. After an unlock that needs the user in the app (a PIN, a security key) no false follows: the next change
	// of the lock ends the attention. It must not call back into the App synchronously.
	OnSSH func(attention bool)
	// OnAgentRequest is called with true when a request of an AI agent was found that was not open before, and with false once
	// none is open any more (spec/17 §10). It must not call back into the App synchronously.
	OnAgentRequest func(open bool)
	// OnBrokenChain is called when a question about a damaged chain of item changes opens (attention true) or closes
	// (Bindings.GetBrokenChain). It must not call back into the App synchronously.
	OnBrokenChain func(attention bool)
	// OnTouch is called each time a security key starts to wait for a touch, with the number of the touch in its ceremony
	// (from 1), and with 0 when the key is done. It must not call back into the App synchronously.
	OnTouch func(number int)
	// IconRoots are the trusted CAs of the icon service (spec/19 IC-6); nil means the system roots.
	IconRoots *x509.CertPool
	// Breach is the client of the breach check (spec/10 §5, internal/pwned); nil means the app offers none.
	Breach health.Fetcher
	// SecurityKeys opens the connected FIDO2 security keys for the security-key unlock (07 KS-9; hidraw.System on
	// Linux); nil means the app offers none.
	SecurityKeys ctap.Opener
	// Attestation is the attestation root list of the local check (05 SK-4a, 07 KS-14c 3); nil means the list compiled
	// into the binary.
	Attestation *attestation.List
	// AutoType types into other programs (spec/25, the desktop's RemoteDesktop portal and window); nil means the app
	// offers no Auto-Type.
	AutoType AutoTyper
	// Storage is the key storage the device registers (DV-2): logs.StorageHardware when the key store keeps the
	// platform secret behind a hardware key with user authentication (Android Keystore, 07 §2.5), else ""
	// (logs.StorageSoftware).
	Storage string
	// ImportWorker is the binary that runs the import worker (spec/11 IE-24): the app's own executable, started as
	// "<binary> import-worker"; "" means the app offers no import.
	ImportWorker string
	// IdP configures the IdP login (spec/24 IP-8a, internal/idpflow); the zero value uses the defaults and opens the
	// authorization URL with Desktop.OpenURL in the system browser.
	IdP idpflow.Config
	// Ready is closed by the host once the IPC filter of its webview is installed (spec/26 WV-3, OI-78); until then
	// no binding answers, so nothing reaches the page (and no script it holds) before every message is filtered.
	// nil means no gate (hosts without a webview, tests).
	Ready <-chan struct{}
}

// App is the desktop app's backend: one device, its lock state and the narrow operations of the bindings. All
// operations are serialised by one mutex; dialogs and the waits for another device or a security key run outside it,
// and the server calls inside it end when the app locks (lockGate).
type App struct {
	// dir is the data directory of the account in use: cfg.Dir or one beside it (accounts.go).
	dir  string
	cfg  Config
	clip *clipper

	mu      stdsync.Mutex
	s       *session // nil while locked; set by setSession
	pairing *pairing
	onboard *onboarding // an account creation or a recovery that waits for the user (onboard.go)
	// lockSeq counts the locks: a dialog that ran without mu belongs to the current session only
	// if it did not change meanwhile.
	lockSeq  uint64
	early    earlyView   // what reads are answered from while an operation asks the server (early.go)
	gate     *lockGate   // lets Lock through (interrupt.go)
	unlocked atomic.Bool // s != nil, readable without mu
	// keyTries is how many more PINs the security key takes that refused the last one.
	keyTries atomic.Int64
	idle     *idleTimer
	next     *idleTimer // the next sync by itself (syncEvery)
	status   syncState
	broken   brokenGate   // the question about a damaged chain (broken.go), with a mutex of its own
	agent    *agentHost   // nil without AgentSocket
	browser  *browserHost // nil until ServeBrowser
	passkeys *passkeyPrompts
	// iconClient reaches the icon service (spec/19 IC-6); built on the first refresh.
	iconClient *http.Client
	secrets    *browserext.Limiter
	// decidedAgents are the agent requests this app decided while it runs (agents.go, OI-240).
	decidedAgents map[logs.ID]bool
	// toldAgents are the hashes of the open agent requests that OnAgentRequest reported.
	toldAgents map[string]bool
	quiet      atomic.Bool        // Settings.Quiet
	typing     typingHost         // Auto-Type (autotype.go)
	imp        *importState       // the open import dialog (imports.go)
	importBusy bool               // an import worker runs (one at a time)
	idpCancel  context.CancelFunc // ends the IdP login that waits for the browser (idp.go)
	keyCancel  context.CancelFunc // ends the running security-key ceremony of the session (securitykey.go)
	// setupRefused: the last resume of a stored setup with keys was refused by the server (keysetup.go); only then
	// may CancelSetup delete it.
	setupRefused bool
	// creation is the passkey for a website whose key waits to be saved (passkey.go).
	creation *PasskeyCreation
	// newState: the user chose to replace the missing client state at the next unlock (stored.go).
	newState   bool
	idpPending *idpPending // the IdP login of a mobile app that waits for its redirect (mobile.go)
	// breachMu serialises the breach checks, which run without mu (settings.go); it is taken before mu, never while
	// mu is held.
	breachMu stdsync.Mutex
	// told is the lock state the host was told last (tellLock); tellMu guards it and is never taken before mu.
	tellMu stdsync.Mutex
	told   bool
}

// secretWindows bound the secrets that leave Go on a call of the UI: revealed and copied values, revealed diff and
// submission values, new links (OI-78). A person stays far below them; a script injected into the webview that
// iterates the bound methods is slowed to this pace.
var secretWindows = []browserext.Window{{N: 60, D: time.Minute}, {N: 600, D: time.Hour}}

// allowSecret counts a secret that is about to leave Go; past the limit it is refused with CodeQuota. a.mu is held.
func (a *App) allowSecret() error {
	if !a.secrets.Allow(a.cfg.Clock.Now()) {
		return CodeQuota
	}
	return nil
}

// syncState is what getSyncStatus reports between syncs.
type syncState struct {
	last    time.Time
	problem error
	failed  []logs.ID
}

// New returns an App over cfg.
func New(cfg Config) *App {
	if cfg.Clock == nil {
		cfg.Clock = SystemClock{}
	}
	if cfg.Attestation == nil {
		cfg.Attestation = attestation.Embedded()
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ClipboardTimeout == 0 {
		cfg.ClipboardTimeout = DefaultClipboardTimeout
	}
	if cfg.OnLock == nil {
		cfg.OnLock = func(string) {}
	}
	if cfg.OnBrokenChain == nil {
		cfg.OnBrokenChain = func(bool) {}
	}
	if cfg.OnAgentRequest == nil {
		cfg.OnAgentRequest = func(bool) {}
	}
	if cfg.OnSSH == nil {
		cfg.OnSSH = func(bool) {}
	}
	if cfg.Storage == "" {
		cfg.Storage = logs.StorageSoftware
	}
	a := &App{cfg: cfg, dir: cfg.Dir, clip: &clipper{cb: cfg.Clipboard, clock: cfg.Clock, after: cfg.ClipboardTimeout},
		secrets: browserext.NewLimiter(secretWindows...), decidedAgents: map[logs.ID]bool{}, toldAgents: map[string]bool{}, gate: newLockGate(),
		passkeys: newPasskeyPrompts(cfg.Clock)}
	a.idle = &idleTimer{clock: cfg.Clock, due: a.Lock}
	a.next = &idleTimer{clock: cfg.Clock, due: func() { _ = a.resync(context.Background()) }} // SyncStatus says how it went
	a.agent = newAgentHost(a)
	return a
}

func (a *App) now() uint64 { return uint64(a.cfg.Clock.Now().Unix()) } //nolint:gosec // G115: the clock is after 1970

// LockState reports the lock state; it never waits for a running operation.
func (a *App) LockState() string {
	if a.isOpen() {
		return Unlocked
	}
	return Locked
}

// isOpen reports whether the app is unlocked; a lock that was asked for counts at once.
func (a *App) isOpen() bool { return a.unlocked.Load() && !a.gate.requested() }

// Lock drops every key and decrypted value and clears a copied value (07 KS-5). It is what the idle timer, the
// screen lock and suspend (desktop/, logind) and the user's "lock" call. It waits for no dialog, server or key store
// (KS-5a): it cancels the running operation first.
func (a *App) Lock() {
	defer a.tellLock()
	if !a.gate.request() {
		return // a device is being set up: no session is open, and the setup locks when it is done (setUp)
	}
	a.early.drop() // at once: the first sync holds a.mu
	a.tellLock()
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.gate.done()
	a.lockLocked()
}

// lockLocked locks with a.mu held. The caller calls tellLock once it released a.mu.
func (a *App) lockLocked() {
	a.idle.stop()
	a.next.stop()
	a.dropImportLocked()
	if a.idpCancel != nil {
		a.idpCancel() // the login's token would be presented in a session that is gone
	}
	if a.keyCancel != nil {
		a.keyCancel() // the ceremony's platform secret and PIN hash go with the session (07 KS-14e)
	}
	a.idpPending = nil
	a.dropCreationLocked()
	a.lockSeq++
	if a.s == nil {
		return
	}
	a.tellAgents(nil) // what was open is not watched any more
	a.agentLockLocked()
	a.browserLockLocked()
	a.stopAutoTypeLocked(autotype.ReasonLocked)
	a.s.flush()
	a.s.wipe()
	a.setSession(nil)
}

// touch records a call from the UI: it restarts the idle timer while unlocked.
func (a *App) touch() { a.idle.touch() }

// startIdle starts the idle timer of the open session; a.mu is held.
func (a *App) startIdle() { a.idle.start(a.cfg.IdleTimeout) }

// Unlock reads the platform secret from the key store (the store's own prompt is the user presence, KS-2), signs
// in, checks the account log against the persisted high-water mark, restores the device and syncs. When the server
// is unreachable or forks, it opens read-only on the device's own validated copies (07 CS-18).
func (a *App) Unlock(ctx context.Context) error { return a.UnlockWithPIN(ctx, "") }

// UnlockWithPIN is Unlock with the PIN of a device whose key the TPM seals; without it that is CodeTPMPINRequired (07 KS-25).
func (a *App) UnlockWithPIN(ctx context.Context, pin string) error {
	return a.opening(ctx, func(ctx context.Context) (*record, crypto.Secret, error) {
		rec, err := a.loadRecord()
		if err != nil {
			return nil, nil, err
		}
		ps, err := a.storedPlatformSecret(ctx, rec, pin)
		return rec, ps, err
	}, func() {})
}

// unlocking runs fn, which opens a session; a.mu is held. A lock meanwhile ends it: the key store's prompt and the
// server calls stop, no session stays open and the unlock is CodeCancelled.
func (a *App) unlocking(ctx context.Context, fn func(ctx context.Context) error) error {
	c, end := a.interruptible(ctx)
	defer end()
	err := fn(c)
	if a.gate.requested() {
		a.lockLocked()
		return CodeCancelled
	}
	return err
}

// finishUnlock opens the device of rec with the platform secret ps (from the key store or the security key, 07
// KS-10), keeps ps in the session until the lock (KS-5) and syncs; a.mu is held. A local session (the server is
// unreachable or forks, 07 CS-18) reads its offline copy instead of syncing, and so does a session whose first sync finds
// that the server misses something of the personal vault.
func (a *App) finishUnlock(ctx context.Context, rec *record, ps crypto.Secret) error {
	s, err := a.open(ctx, rec, ps, false)
	if err == nil && s.local != nil {
		err = a.readLocal(ctx, s)
	}
	if err != nil {
		ps.Wipe()
		return err
	}
	s.ps = ps
	a.setSession(s)
	a.startIdle()
	a.startNext()
	ctx, end := a.gate.opened(ctx)
	defer end()
	if s.local == nil {
		a.syncLocked(ctx)
		if a.s == nil {
			return CodeUnavailable // completing a recovery broke off and locked again (RB-4)
		}
		if misses(a.status.problem) {
			a.showOwnLocked(ctx)
		}
	}
	return nil
}

// open restores the device of rec with the platform secret ps and opens its engine (no sync yet): on the served
// account log after the check against the persisted mark (FR-2), or, when the server is unreachable or the served
// log does not hold the mark (a fork, a rollback), read-only on the device's own copies (openLocal, 07 CS-18). With own it is
// online on the copy of the device's own branch, as `symbolon fork` and `symbolon reupload` (03 FR-4, 28 RU-1): for the
// operations that compare it with the served log, not for a sync.
func (a *App) open(ctx context.Context, rec *record, ps crypto.Secret, own bool) (*session, error) {
	k, err := account.DeviceKEK(ps, rec.Authority)
	invariant(err) // the key store returns 32 bytes (unlockLocked)
	saved, err := devicelayer.OpenSaved(k, rec.Authority, rec.Saved)
	if err != nil {
		return nil, err
	}
	if a.pendingSetup() { // a new account with keys that may not be at the server yet (05 §1.1 step 6)
		sk, err := sync.OpenStateKey(k, rec.Authority, rec.StateKey)
		if err != nil {
			return nil, errors.Join(account.ErrSaved, err)
		}
		j, err := a.loadSetup(rec, sk)
		if err != nil {
			return nil, err
		}
		if j != nil {
			return a.resumeSetup(ctx, rec, ps, k, saved, j, sk)
		}
	}
	keys, err := devicelayer.AuthorityKeys(k, saved)
	if err != nil {
		return nil, err
	}
	conn, err := a.cfg.Net.SignIn(ctx, rec.Server, rec.Account, rec.Authority, keys)
	if unreachable(err) && !own {
		return a.openLocal(rec, ps, k, saved, err)
	}
	if err != nil {
		return nil, err
	}
	sk, st, err := a.state(k, rec)
	stored := sync.StoredRequired
	if a.newState && errors.Is(err, sync.ErrStateMissing) { // the user's choice (stored.go)
		st, stored, err = &sync.ClientState{}, sync.StoredNew, nil
		saved.Status = account.StatusUnconfirmed
	}
	if err != nil {
		return nil, err
	}
	// A rotation this device journalled (removing a device) whose upload broke off is resumed (05 §18 RB-4).
	j, err := devicelayer.LoadJournal(a.files())
	if err != nil {
		return nil, err
	}
	l, onCopy, err := devicelayer.AccountLog(ctx, conn, rec.Account, st, own, j)
	if !own && (unreachable(err) || misses(err)) {
		return a.openLocal(rec, ps, k, saved, err) // FR-4: no writes; the own branch stays readable
	}
	if err != nil {
		return nil, err
	}
	d, applied, err := devicelayer.RestoreWithJournal(l, saved, j, a.restoreOptions(ps, rec, l),
		func(sealed []byte) (*account.Saved, error) { return devicelayer.OpenSaved(k, rec.Authority, sealed) })
	if err != nil {
		return nil, err
	}
	s, err := a.newSession(rec, k, sk, d, conn, "", stored)
	if err != nil {
		return nil, err
	}
	if stored == sync.StoredNew { // the record before the state: an unlock that ends in between finds it still missing
		if err := errors.Join(s.save(), s.eng.Persist()); err != nil {
			return nil, err
		}
		a.newState = false
	}
	if onCopy { // a journal stays until the device runs on the served log again
		err = s.eng.LoadAKChain(ctx, d) // the names of authorities added under older epochs
	} else {
		s.reanchor = applied
		err = s.layer().SettleJournal(ctx, j, applied)
	}
	if err != nil {
		s.wipe()
		return nil, err
	}
	return s, nil
}

// restoreOptions are the options of a device restored on l: storage is the value its authority registered (02 DV-4),
// which core/account re-registers at a fork resolution or a join; the configured one only without that authority.
func (a *App) restoreOptions(ps crypto.Secret, rec *record, l *logs.AccountLog) account.Options {
	o := a.options(ps, rec.Name, a.cfg.Storage)
	if au, ok := l.Authority(rec.Authority); ok && au.Storage != "" {
		o.Storage = au.Storage
	}
	return o
}

// options are the account options of this device (07 KS-4: storage "software" unless the key store is hardware,
// 07 §2.5).
func (a *App) options(ps crypto.Secret, name, storage string) account.Options {
	return account.Options{Platform: ps, Storage: storage, Name: name, Now: a.now}
}

// newSession opens the engine of a restored, paired, created or recovered device online: the engine records the
// server's answers and keeps the offline copy beside the client state (devicelayer.OfflineCopy, 07 CS-18), flushed
// after every sync and at the lock. rp is the RP ID a new client state pins ("" when the state exists or a pairing
// handover brings it, 07 RI-7); stored says what the engine expects of the stored state (07 CS-23).
func (a *App) newSession(rec *record, k, sk crypto.Secret, d *account.Device, conn Conn, rp string,
	stored sync.StoredState) (*session, error) {
	c := devicelayer.NewOfflineCopy(a.syncStore(), sk, d.Authority())
	s, err := a.sessionOver(rec, k, sk, d, conn, c.Transport(conn), c.Store(a.syncStore()), conn, rp, stored)
	if err != nil {
		return nil, err
	}
	a.early.handOn(s, c)
	s.offline = c
	return s, nil
}

// sessionOver opens the engine of a device over a transport and store; tt reaches the transparency log (spec/20), nil
// in a local session (the engine then reports the persisted view and scans nothing).
func (a *App) sessionOver(rec *record, k, sk crypto.Secret, d *account.Device, conn Conn, t sync.Transport,
	store sync.Store, tt sync.TransparencyTransport, rp string, stored sync.StoredState) (*session, error) {
	saved := d.Saved()
	g := &devicelayer.RelayGuard{Transport: t}
	var s *session // the engine asks it only in operations of the session
	ahead, _ := conn.(sync.AheadTransport)
	eng, err := sync.Open(sync.Config{Transport: g, Ahead: ahead, Store: store, StateKey: sk, Account: d,
		Holder: d.Authority(), Server: rec.Server, Joined: string(saved.Joined), Status: string(saved.Status),
		Now: a.now, RPID: rp, Transparency: tt, Stored: stored,
		ConfirmBroken: func(b *sync.BrokenHeadsError) bool { return s.confirmBroken(b) }})
	if err != nil {
		return nil, err
	}
	s = &session{app: a, rec: rec, kek: k, sk: sk, d: d, eng: eng, conn: conn, guard: g,
		former: map[key]*entry{}, stopped: map[logs.ID]sync.Contradiction{}, shown: map[logs.ID]map[logs.ID][]byte{},
		released: map[logs.ID]sync.Release{}, vaultReleases: map[logs.ID]sync.VaultRelease{}, viewed: map[logs.ID]logs.LogRef{},
		answers: map[answerID]*answer{}, drafts: map[logs.ID]policyDraft{},
		opened:   map[items.Hash]*entry{},
		offered:  map[logs.ID]logs.AccountRef{},
		logForks: map[logs.LogID]sync.LogFork{}}
	if err := s.checkKeys(); err != nil {
		return nil, err
	}
	if err := s.loadSettings(); err != nil {
		return nil, err
	}
	if err := s.loadAutoType(); err != nil {
		return nil, err
	}
	s.loadAlerts()
	a.applySettings(s.settings)
	return s, nil
}

// syncLocked syncs and records the outcome for getSyncStatus. A failed sync keeps the app unlocked with the state
// validated so far (CS-10); the UI shows the problem. A local session tries to go online instead (07 CS-18).
// A confirmed device with a recovery in progress completes it here (confirm.go); an upload of that rotation that
// broke off locks the app (RB-4), and the caller finds a.s nil.
func (a *App) syncLocked(ctx context.Context) {
	defer a.startNext()
	if a.s.local != nil {
		a.reconnectLocked(ctx)
		return
	}
	s := a.s
	failed, err := s.refresh(ctx)
	if err == nil {
		err = s.reanchorPending(ctx)
	}
	if errors.Is(err, sync.ErrStateChanged) { // 07 CS-4a: the new session has synced
		if err = a.reopenLocked(ctx); err == nil {
			failed = a.status.failed
		}
	}
	if err == nil {
		err = a.s.completeRecovery(ctx)
	}
	if a.s != nil {
		a.s.flush() // the lock after a broken-off recovery flushed already
	}
	a.status.failed = failed
	a.status.problem = err
	if err == nil {
		a.status.last = a.cfg.Clock.Now()
	}
	if a.s == nil {
		return
	}
	a.agentSyncedLocked(err)
}

// Sync syncs now.
func (a *App) Sync(ctx context.Context) (SyncStatus, error) {
	return online(a, ctx, func(ctx context.Context, _ *session) (SyncStatus, error) {
		a.syncLocked(ctx)
		if a.s == nil {
			return SyncStatus{}, CodeUnavailable
		}
		return a.syncStatusLocked(), nil
	})
}

// startNext starts the wait for the next sync by itself, in an open session of a host that hears of it; a.mu is held.
func (a *App) startNext() {
	if a.s != nil && a.cfg.OnSynced != nil {
		a.next.start(syncEvery)
	}
}

// resync is Sync for a caller other than the UI, which hears of it. It is no activity of the user: the idle lock comes as if
// it had not been.
func (a *App) resync(ctx context.Context) error {
	_, err := a.Sync(ctx)
	if err == nil && a.cfg.OnSynced != nil {
		a.cfg.OnSynced("")
	}
	return err
}

// SyncStatus reports the last sync.
func (a *App) SyncStatus() (SyncStatus, error) {
	return peek(a, func(s *session) (SyncStatus, error) {
		if s.before != nil {
			return s.before.status, nil
		}
		if errors.Is(s.local, errEarly) {
			return SyncStatus{State: "syncing", Device: string(s.d.Status()), FailedVaults: []string{}}, nil
		}
		return a.syncStatusLocked(), nil
	})
}

func (a *App) syncStatusLocked() SyncStatus {
	st := SyncStatus{State: "ok", Device: string(a.s.d.Status()), FailedVaults: []string{},
		MaintenancePending: a.s.d.Log().PendingRotation(), LocalCopy: a.s.local != nil}
	if !a.status.last.IsZero() {
		st.LastSync = ptr(iso(a.status.last))
	}
	for _, v := range a.status.failed {
		st.FailedVaults = append(st.FailedVaults, v.String())
	}
	if a.status.problem != nil {
		code := codeOf(a.status.problem)
		st.Problem = ptr(string(code))
		st.State = "error"
		if code == CodeUnavailable {
			st.State = "offline"
		}
	}
	return st
}

// Setup reports whether this installation holds a device.
func (a *App) Setup() (Setup, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var ks *string
	if a.cfg.Store != nil {
		ks = ptr(a.cfg.Store.Kind())
	}
	if a.pairing != nil {
		return Setup{Kind: "pairing", KeyStore: ks, Code: ptr(a.pairing.code), Accounts: []AccountChoice{}}, nil
	}
	rec, err := a.loadRecord()
	if errors.Is(err, errNoDevice) {
		return Setup{Kind: "new", KeyStore: ks, Accounts: a.accounts()}, nil
	}
	if err != nil {
		return Setup{}, err
	}
	return Setup{Kind: "ready", KeyStore: ptr(rec.KeyStore), Accounts: a.accounts()}, nil
}

// session returns the unlocked session or CodeLocked; a.mu must be held.
func (a *App) session() (*session, error) {
	if a.s == nil {
		return nil, CodeLocked
	}
	return a.s, nil
}

// with runs fn on the unlocked session under the mutex; fn asks no server, key store or user (see online).
func with[T any](a *App, fn func(s *session) (T, error)) (T, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, err := a.session()
	if err != nil {
		var zero T
		return zero, err
	}
	return fn(s)
}

func ptr[T any](v T) *T { return &v }

// invariant panics if an operation failed that cannot fail with the inputs the app prepared itself (a 32-byte key,
// a seed that opened under the key it was sealed with). Such a failure is a bug, not a user error or an attack
// (docs/engineering.md, testing standard 5).
func invariant(err error) {
	if err != nil {
		panic(fmt.Sprintf("vaultapp: internal error: %v", err))
	}
}

func iso(t time.Time) string {
	t = t.UTC()
	if t.Year() > 9999 { // a time the server made up; no UI reads more digits
		t = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	}
	return t.Format(time.RFC3339)
}
