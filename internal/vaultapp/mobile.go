package vaultapp

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/idpflow"
)

// Mobile holds the calls of the mobile apps that the desktop UI contract (Bindings) does not have, over the same
// logic (OI-89, OI-250): attachments through files the platform opened (Android's document picker hands the app a
// file descriptor, not a path), approving a pairing on this device in two steps, typed or scanned as a QR code (05
// PR-9, PR-10), and the IdP login with a claimed https redirect (spec/24 IP-8b). Every call counts as user activity
// and returns errors only as a Code.
type Mobile struct {
	b *Bindings
}

// NewMobile returns the mobile surface of an App.
func NewMobile(a *App) *Mobile { return &Mobile{b: NewBindings(a)} }

// AddAttachmentFile attaches the open file f under the base name of name, with the same rules as AddAttachment: no
// attachments on TOTP items, at most items.MaxAttachments, a regular file of at most 256 MiB, the media type from the
// name's extension (AT-1, AT-6, AT-8). It closes f in every case.
func (m *Mobile) AddAttachmentFile(itemID string, f *os.File, name string) (*AttachmentView, error) {
	defer func() { _ = f.Close() }()
	return on(m.b, func(ctx context.Context, s *session) (*AttachmentView, error) {
		e, err := s.attachable(itemID)
		if err != nil {
			return nil, err
		}
		base := filepath.Base(name)
		if base == "." || base == "/" {
			return nil, CodeInvalid
		}
		return s.attach(ctx, e, f, base)
	})
}

// SaveAttachmentFile writes an attachment of a live item into the open file f, which it closes. As AT-10 requires,
// every chunk is downloaded and verified into a temporary file in the app's data directory first; only then is the
// plaintext copied into f. On an error f may hold a partial copy: the app removes the document it created.
func (m *Mobile) SaveAttachmentFile(itemID, attachmentID string, f *os.File) error {
	_, err := on(m.b, func(ctx context.Context, s *session) (struct{}, error) {
		e, ref, err := s.attachment(itemID, attachmentID)
		if err != nil {
			return struct{}{}, err
		}
		tmp, err := os.CreateTemp(s.app.cfg.Dir, ".symbolon-download-*")
		if err != nil {
			return struct{}{}, err
		}
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}()
		if err := errors.Join(s.download(ctx, e.vault, e.rev, ref, tmp), ctx.Err()); err != nil {
			return struct{}{}, err
		}
		_, err = io.Copy(f, io.NewSectionReader(tmp, 0, int64(ref.Length))) //nolint:gosec // G115: at most MaxChunks MiB
		return struct{}{}, err
	})
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return codeOf(cerr)
	}
	return nil
}

// PairingRequestView is a pairing request as this device verified it (05 PR-1): the new device's name, its key
// storage and the id of its authority, which ApprovePairing must name.
type PairingRequestView struct {
	AuthorityID string
	Name        string
	Storage     string
}

// ExpectPairing opens the account's pairing window at the server for 10 minutes (05 PR-11): the app calls it when
// the user opens "add device", before the new device shows its code; only then does the server accept the new
// device's request. Opening it again renews it.
func (m *Mobile) ExpectPairing() error {
	_, err := on(m.b, func(ctx context.Context, s *session) (struct{}, error) {
		if err := s.writable(); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.eng.OpenPairingWindow(ctx)
	})
	return err
}

// ReceivePairing fetches and verifies the request of a pairing code typed on this device (05 §3 step 3, PR-1) and
// keeps it in the unlocked session until ApprovePairing or DeclinePairing (PR-10); a lock discards it. A code is used
// once on this device (PR-5): a code that failed or was declined cannot be received again.
func (m *Mobile) ReceivePairing(code string) (PairingRequestView, error) {
	return on(m.b, func(ctx context.Context, s *session) (PairingRequestView, error) {
		return s.receivePairing(ctx, code)
	})
}

// ReceivePairingQR is ReceivePairing for the payload of a scanned QR code (05 PR-9): only the exact payload a
// device shows is accepted, before anything is fetched.
func (m *Mobile) ReceivePairingQR(payload string) (PairingRequestView, error) {
	return on(m.b, func(ctx context.Context, s *session) (PairingRequestView, error) {
		code, err := account.PairingCodeFromQR(payload)
		if err != nil {
			return PairingRequestView{}, err
		}
		return s.receivePairing(ctx, code)
	})
}

// receivePairing replaces a kept request with the request of code.
func (s *session) receivePairing(ctx context.Context, code string) (PairingRequestView, error) {
	s.pairRequest = nil
	if err := s.writable(); err != nil {
		return PairingRequestView{}, err
	}
	r, err := s.eng.ReceivePairing(ctx, s.d, code)
	if err != nil {
		return PairingRequestView{}, err
	}
	s.pairRequest = r
	return PairingRequestView{AuthorityID: r.Authority().String(), Name: text.Display(r.Name), Storage: r.Storage},
		nil
}

// ApprovePairing adds the device of the kept request (05 §3 step 4) if it is the one the user saw (authorityID);
// "not-found" without a kept request, "integrity" for another authority (the request is then discarded).
func (m *Mobile) ApprovePairing(authorityID string) error {
	_, err := on(m.b, func(ctx context.Context, s *session) (struct{}, error) {
		r := s.pairRequest
		s.pairRequest = nil
		if r == nil {
			return struct{}{}, CodeNotFound
		}
		if r.Authority().String() != authorityID {
			return struct{}{}, CodeIntegrity
		}
		if err := s.writable(); err != nil {
			return struct{}{}, err
		}
		if err := s.eng.CompletePairing(ctx, s.d, r); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.save()
	})
	return err
}

// DeclinePairing discards a kept request.
func (m *Mobile) DeclinePairing() error {
	_, err := on(m.b, func(_ context.Context, s *session) (struct{}, error) {
		s.pairRequest = nil
		return struct{}{}, nil
	})
	return err
}

// idpPending is an IdP login of a mobile app that waits for its redirect (spec/24 IP-8b).
type idpPending struct {
	run   *idpRun
	flow  *idpflow.Flow
	until time.Time
}

// ListIdPOrgs lists the orgs whose policy requires an IdP login (as Bindings.ListIdPOrgs).
func (m *Mobile) ListIdPOrgs() ([]IdPOrgView, error) { return m.b.ListIdPOrgs() }

// StartIdPLogin prepares the IdP login of an org with the app's claimed redirect URI (spec/24 IP-8b) and returns the
// authorization URL to open in the browser. It replaces a login that still waits; the login expires after
// idpflow.DefaultTimeout, with a lock and with CancelIdPLogin.
func (m *Mobile) StartIdPLogin(orgID, redirect string) (string, error) {
	return run(m.b, func(ctx context.Context) (string, error) { return m.b.app.idpBegin(ctx, orgID, redirect) })
}

// FinishIdPLogin takes the redirect the platform handed to the app: a callback that is not one of the waiting login
// (another target, another or no state) is "integrity" and leaves the login waiting; the IdP's error is "cancelled";
// otherwise the code is exchanged and the token checked, presented and recorded as in IdPLogin.
func (m *Mobile) FinishIdPLogin(callback string) (IdPLoginResult, error) {
	return run(m.b, func(ctx context.Context) (IdPLoginResult, error) { return m.b.app.idpRedirected(ctx, callback) })
}

// CancelIdPLogin forgets a login that waits for its redirect.
func (m *Mobile) CancelIdPLogin() error {
	return do(m.b, func(context.Context) error {
		m.b.app.mu.Lock()
		defer m.b.app.mu.Unlock()
		m.b.app.idpPending = nil
		return nil
	})
}

// idpBegin syncs the org, fetches the IdP's documents outside the lock and keeps the login.
func (a *App) idpBegin(ctx context.Context, orgID, redirect string) (string, error) {
	r, err := online(a, ctx, func(ctx context.Context, s *session) (*idpRun, error) {
		a.idpPending = nil
		return a.startIdP(ctx, s, orgID)
	})
	if err != nil {
		return "", err
	}
	f, err := a.cfg.IdP.Begin(ctx, idpflow.Request{Issuer: r.policy.Issuer, ClientID: r.policy.ClientID,
		Group: r.policy.Group, SessionKey: r.key}, redirect)
	if err != nil {
		return "", idpCode(err)
	}
	return with(a, func(s *session) (string, error) {
		if s != r.s {
			return "", CodeLocked
		}
		a.idpPending = &idpPending{run: r, flow: f, until: a.cfg.Clock.Now().Add(idpTimeout(a.cfg.IdP))}
		return f.URL, nil
	})
}

// idpTimeout is how long a login waits for its redirect (IP-6).
func idpTimeout(c idpflow.Config) time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return idpflow.DefaultTimeout
}

// idpRedirected checks the callback against the waiting login, exchanges the code outside the lock and finishes.
func (a *App) idpRedirected(ctx context.Context, callback string) (IdPLoginResult, error) {
	type taken struct {
		p    *idpPending
		code string
	}
	t, err := with(a, func(*session) (taken, error) {
		p := a.idpPending
		if p == nil {
			return taken{}, CodeNotFound
		}
		if !a.cfg.Clock.Now().Before(p.until) {
			a.idpPending = nil
			return taken{}, CodeCancelled
		}
		code, err := p.flow.Code(callback)
		if errors.Is(err, idpflow.ErrState) {
			return taken{}, CodeIntegrity // not this login's callback: the login keeps waiting
		}
		a.idpPending = nil
		if err != nil {
			return taken{}, idpCode(err) // the IdP ended the login
		}
		return taken{p: p, code: code}, nil
	})
	if err != nil {
		return IdPLoginResult{}, err
	}
	res, ferr := t.p.flow.Finish(ctx, t.code)
	return online(a, ctx, func(ctx context.Context, s *session) (IdPLoginResult, error) {
		if s != t.p.run.s {
			return IdPLoginResult{}, CodeLocked // locked and unlocked during the exchange
		}
		if ferr != nil {
			return IdPLoginResult{}, idpCode(ferr)
		}
		return a.finishIdP(ctx, t.p.run, res)
	})
}
