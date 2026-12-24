package vaultapp

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// pairing is a pairing of this installation as a new device (05 §3) that waits for the existing device.
type pairing struct {
	server, handle, name string
	acct                 logs.ID
	storeID              string
	ps                   crypto.Secret
	n                    *account.NewDevice
	anon                 sync.Transport
	poll                 []byte
	code                 string
	cancel               context.CancelFunc
	ctx                  context.Context
	waiting              bool
	// keys: a pairing with security keys (StartKeyPairing); storeID is then "" and the secret exists only in memory
	// and the keys' wraps.
	keys *keyJoin
}

// maxDeviceName bounds the device name typed in the setup screen (it is encrypted into the account log).
const maxDeviceName = 64

// checkServer accepts an https origin without path, query, fragment or user info.
func checkServer(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", CodeInvalid
	}
	if u.Scheme != "https" {
		return "", CodeInvalid
	}
	if u.Host == "" {
		return "", CodeInvalid
	}
	if u.User != nil {
		return "", CodeInvalid
	}
	if strings.TrimSuffix(u.Path, "/") != "" {
		return "", CodeInvalid
	}
	if u.RawQuery != "" {
		return "", CodeInvalid
	}
	if u.Fragment != "" {
		return "", CodeInvalid
	}
	return "https://" + u.Host, nil
}

// checkName accepts a device name of 1 to maxDeviceName characters without control characters.
func checkName(name string) error {
	n := len([]rune(name))
	if n == 0 {
		return CodeInvalid
	}
	if n > maxDeviceName {
		return CodeInvalid
	}
	for _, r := range name {
		if r < 0x20 {
			return CodeInvalid
		}
		if r == 0x7f {
			return CodeInvalid
		}
	}
	return nil
}

// StartPairing creates the platform secret in the key store (KS-1), starts the pairing rendezvous for the account
// of handle and returns the pairing code that the user types on a device of the account.
func (a *App) StartPairing(ctx context.Context, req PairingRequest) (PairingCode, error) {
	return setUp(a, ctx, func(ctx context.Context) (PairingCode, error) { return a.startPairingLocked(ctx, req) })
}

func (a *App) startPairingLocked(ctx context.Context, req PairingRequest) (PairingCode, error) {
	if a.pairing != nil {
		return PairingCode{}, CodeInvalid
	}
	a.dropOnboarding(ctx) // the user switched from creating or recovering an account to pairing
	if _, err := a.loadRecord(); !errors.Is(err, errNoDevice) {
		return PairingCode{}, CodeInvalid // a device exists (or the record is unreadable): never overwrite it
	}
	if a.cfg.Store == nil {
		return PairingCode{}, keystore.ErrUnavailable
	}
	server, err := checkServer(strings.TrimSpace(req.Server))
	if err != nil {
		return PairingCode{}, err
	}
	name := norm.NFC.String(strings.TrimSpace(req.DeviceName))
	if err := checkName(name); err != nil {
		return PairingCode{}, err
	}
	handle := norm.NFC.String(strings.TrimSpace(req.Handle))
	if handle == "" {
		return PairingCode{}, CodeInvalid
	}
	acct, err := a.cfg.Net.Resolve(ctx, server, handle)
	if err != nil {
		return PairingCode{}, err
	}
	storeID := keystore.NewID()
	ps, err := a.cfg.Store.Create(ctx, storeID)
	if err != nil {
		return PairingCode{}, err
	}
	p, err := a.startRendezvous(ctx, server, acct, a.options(ps, name))
	if err != nil {
		ps.Wipe()
		_ = a.cfg.Store.Delete(context.WithoutCancel(ctx), storeID)
		return PairingCode{}, err
	}
	p.handle, p.storeID = handle, storeID
	a.pairing = p
	return PairingCode{Code: p.code}, nil
}

// startRendezvous creates N's device with opts and uploads U (05 §3 steps 1–2, PR-5); the pairing holds
// opts.Platform from then on.
func (a *App) startRendezvous(ctx context.Context, server string, acct logs.ID, opts account.Options) (*pairing,
	error) {
	n, err := account.StartPairing(acct, opts)
	invariant(err) // a 32-byte secret, a checked name of at most 64 characters and storage
	anon, err := a.cfg.Net.Anonymous(ctx, server)
	if err != nil {
		return nil, err
	}
	poll, err := sync.StartPairing(ctx, anon, n, acct)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithCancel(context.Background())
	return &pairing{server: server, name: opts.Name, acct: acct, ps: opts.Platform, n: n, anon: anon, poll: poll,
		code: n.Code(), ctx: pctx, cancel: cancel}, nil
}

// AwaitPairing waits until the existing device approved the pairing, then signs in, finishes the pairing (the
// handover is a lower bound for every log and head, HO-1), stores the device record and unlocks. It returns
// CodeCancelled after CancelPairing and when the other device does not answer within the pairing timeout.
func (a *App) AwaitPairing(ctx context.Context) error {
	a.mu.Lock()
	p := a.pairing
	if p == nil {
		a.mu.Unlock()
		return CodeInvalid
	}
	if p.waiting {
		a.mu.Unlock()
		return CodeInvalid
	}
	p.waiting = true
	a.mu.Unlock()

	resp, err := a.waitResponse(ctx, p)
	_, err = setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		if err == nil {
			err = a.finishPairing(ctx, p, resp)
		}
		if err != nil {
			a.dropPairing(ctx, p)
			return struct{}{}, err
		}
		a.pairing = nil
		return struct{}{}, nil
	})
	return err
}

// waitResponse polls the rendezvous until the response arrives, the timeout passes or the pairing is cancelled.
func (a *App) waitResponse(ctx context.Context, p *pairing) (account.PairingResponse, error) {
	deadline := a.cfg.Clock.Now().Add(pairingTimeout)
	for {
		resp, err := sync.TakePairing(ctx, p.anon, p.n, p.poll)
		if err == nil {
			return resp, nil
		}
		if !errors.Is(err, sync.ErrNotReady) {
			return account.PairingResponse{}, err
		}
		if !a.cfg.Clock.Now().Before(deadline) {
			return account.PairingResponse{}, CodeCancelled
		}
		if err := a.cfg.Clock.Sleep(p.ctx, pollInterval); err != nil {
			return account.PairingResponse{}, CodeCancelled
		}
	}
}

// finishPairing completes the pairing with a.mu held.
func (a *App) finishPairing(ctx context.Context, p *pairing, resp account.PairingResponse) error {
	conn, err := a.cfg.Net.SignIn(ctx, p.server, p.acct, p.n.Authority(), p.n.Signer())
	if err != nil {
		return err
	}
	d, handover, err := sync.FinishPairingAs(ctx, conn, p.n, p.acct, resp)
	if err != nil {
		return err
	}
	k, err := account.DeviceKEK(p.ps, d.Authority())
	invariant(err) // a 32-byte platform secret (keystore.SecretSize)
	sk, wrap, err := sync.NewStateKey(k, d.Authority())
	invariant(err) // KEK_dev is 32 bytes
	rec := &record{V: recordVersion, Server: p.server, Handle: p.handle, Account: p.acct, Name: p.name,
		Authority: d.Authority(), StateKey: wrap, Saved: devicelayer.SealSaved(k, d.Authority(), d.Saved().Encode())}
	if p.keys != nil {
		p.keys.apply(rec)
	} else {
		rec.KeyStore, rec.StoreID = a.cfg.Store.Kind(), p.storeID
	}
	// A pairing that failed after its first sync left a client state of another holder behind.
	if err := a.resetDirs(); err != nil {
		return err
	}
	if p.keys != nil {
		if err := a.files().Save(fileKeyChecks, p.keys.sealChecks(sk, d.Authority())); err != nil {
			return err
		}
	}
	s, err := a.newSession(rec, k, sk, d, conn, "", sync.StoredNew)
	if err != nil {
		return err
	}
	s.ps = p.ps
	// The handover before any vault is synced: vaults of orgs only validate against the org pins it brings (HO-3,
	// PN-4).
	conflicts, err := s.layer().MergeHandover(ctx, handover)
	if err != nil {
		return err
	}
	if err := s.keyConflicts(conflicts); err != nil {
		return err
	}
	failed, err := s.refresh(ctx)
	s.flush()
	if err != nil {
		return err
	}
	a.status.failed = failed
	if err := a.saveRecord(rec); err != nil {
		return err
	}
	a.setSession(s)
	a.status.last, a.status.problem = a.cfg.Clock.Now(), nil
	a.startIdle()
	return nil
}

// dropPairing forgets a pairing that failed or was cancelled and deletes its platform secret.
func (a *App) dropPairing(ctx context.Context, p *pairing) {
	p.cancel()
	p.ps.Wipe()
	if p.storeID != "" {
		_ = a.cfg.Store.Delete(context.WithoutCancel(ctx), p.storeID)
	}
	a.pairing = nil // the only pairing: StartPairing refuses a second one
}

// CancelPairing stops a pairing: a running AwaitPairing returns CodeCancelled; a pairing that nobody waits for is
// dropped at once.
func (a *App) CancelPairing(ctx context.Context) error {
	_, err := setUp(a, ctx, func(ctx context.Context) (struct{}, error) {
		p := a.pairing
		if p == nil {
			return struct{}{}, nil
		}
		if p.waiting {
			p.cancel()
			return struct{}{}, nil
		}
		a.dropPairing(ctx, p)
		return struct{}{}, nil
	})
	return err
}

// errNotWritable explains why a vault cannot be written.
var errNotWritable = fmt.Errorf("%w: the vault is read-only for this device", items.ErrInvalid)
