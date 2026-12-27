package sync

import (
	"context"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
)

// Temporary grants, access requests and break-glass (spec/15): the grantee's check of its own expiry (TG-5), the
// vault admin's revocation of expired grants (TG-6), signed access requests through the server (AR-2…AR-6) and
// break-glass setups, vetoes, first sights and releases (BG-1…BG-8). The logic of the decisions is in core/access;
// this file adds the transport, the client state and the vault-log entries.

// ErrGrantExpired: the own account's temporary grant of the vault has expired by this client's clock (15 TG-5). The
// vault's keys are not loaded or used until a vault admin grants again.
const ErrGrantExpired Error = "sync: the temporary access to this vault has expired"

// AccessTransport is the server's AccessService (15 §4). Everything it returns is untrusted; clients check it with
// core/access against validated logs.
type AccessTransport interface {
	// PutAccessRequest stores a request wire under its id for a vault; expires is the requester's expiry (a hint).
	PutAccessRequest(ctx context.Context, vault, id ID, request []byte, expires uint64) error
	// ListAccessRequests returns the stored requests of a vault (the vault's admins).
	ListAccessRequests(ctx context.Context, vault ID) ([]AccessRecord, error)
	// ListOwnAccessRequests returns the caller's own stored requests.
	ListOwnAccessRequests(ctx context.Context) ([]AccessRecord, error)
	// DeleteAccessRequest deletes a stored request (the vault's admins, or its requester).
	DeleteAccessRequest(ctx context.Context, vault, id ID) error
}

// AccessRecord is a stored request as the server lists it: its id, vault, the account that stored it and the
// server's time of storing (hints) and the wire.
type AccessRecord struct {
	ID        ID
	Vault     ID
	Requester ID
	Request   []byte
	Created   uint64
}

// BreakGlassSeen is a break-glass request this holder validated as a vault admin (07 §2 breakglass, 15 BG-4): the
// request hash, vault, responder, the seq of the setup in force at first sight, the first sight on the holder's own
// clock and the request's expiry. The waiting period counts from Seen; nothing the server says changes it.
type BreakGlassSeen struct {
	Request   Hash   `cbor:"request"`
	Vault     ID     `cbor:"vault"`
	Responder ID     `cbor:"responder"`
	Setup     uint64 `cbor:"setup"`
	Seen      uint64 `cbor:"seen"`
	Expiry    uint64 `cbor:"expiry"`
}

func breakGlassKey(s BreakGlassSeen) []byte { return s.Request[:] }

// AccessRequestView is a stored request as this holder checked it against its validated logs (15 AR-3): the
// decoded request (nil when Err is set: forged, malformed, of a non-member), its status (access.Status*) and, for
// an open break-glass request, the seq of the setup in force at the own first sight, that first sight and the
// earliest release (BG-4, BG-5; Setup is 0 for every other request).
type AccessRequestView struct {
	Server    AccessRecord
	Request   *access.Request
	Err       error
	Status    string
	Setup     uint64
	Seen      uint64
	ReleaseAt uint64
}

// BreakGlassRelease is a break-glass release this holder appended (BG-5): the responder, the request and until.
type BreakGlassRelease struct {
	Responder ID
	Request   Hash
	Until     uint64
}

// grantAllows refuses a vault whose temporary grant to the own account has expired by this client's clock (TG-5)
// and drops the vault's keys from the engine.
func (e *Engine) grantAllows(vault ID, v *logs.VaultLog) error {
	until, expired := access.GrantExpired(v, e.ownAccount(), e.now())
	if !expired {
		return nil
	}
	delete(e.keys.keys, vault)
	return fmt.Errorf("%w (since %d)", ErrGrantExpired, until)
}

// OwnGrant returns the until of the own account's grant of a vault in the copy the engine validated last (0 for
// none or a permanent grant) and whether it has expired by this client's clock (TG-5).
func (e *Engine) OwnGrant(vault ID) (uint64, bool) {
	return access.GrantExpired(e.vault(vault).log, e.ownAccount(), e.now())
}

// ExpireGrants revokes, in a vault the own account administers, every principal whose temporary grant has expired
// by this client's clock, and rotates in the same operation (15 TG-6, 05 §9, as Revoke). It returns the principals revoked;
// nothing when the own account is not an admin of the vault or nothing has expired. The validated log alone decides,
// so a later run completes what an interrupted one left.
func (e *Engine) ExpireGrants(ctx context.Context, d *account.Device, vault ID) ([]ID, error) {
	var out []ID
	err := repeat(func(c *contest) error {
		return e.run(ctx, func(w *ClientState) error {
			ids, err := e.expireGrants(ctx, w, d, vault, c)
			for _, id := range ids {
				if !slices.Contains(out, id) { // an attempt before lost the race for its entries
					out = append(out, id)
				}
			}
			return err
		})
	})
	return out, err
}

func (e *Engine) expireGrants(ctx context.Context, w *ClientState, d *account.Device, vault ID, c *contest) ([]ID, error) {
	if err := e.syncVaultLog(ctx, w, vault, e.vault(vault)); err != nil {
		return nil, err
	}
	l := e.vault(vault).log
	if r, _ := l.RoleAt(e.ownAccount(), l.Head()); r != logs.RoleAdmin {
		return nil, nil
	}
	ids := access.Expired(l, e.now())
	if len(ids) > 0 {
		return ids, e.rotate(ctx, w, d, vault, ids, c)
	}
	if c.lost > 0 && l.RotationPending() { // the attempt before appended the revokes only
		return nil, e.rotate(ctx, w, d, vault, nil, c)
	}
	return nil, nil
}

// RequestAccess signs an access request of the own account (15 AR-2) and stores it at the server. It returns the
// request id (its nonce).
func (e *Engine) RequestAccess(ctx context.Context, d *account.Device, at AccessTransport, p access.Params) (ID, error) {
	identity, err := writerOf(d)
	if err != nil {
		return ID{}, err
	}
	own := e.cfg.Account.Log()
	r, wire, err := access.NewRequest(identity, own.Ref(), own.Head(), p, e.now())
	if err != nil {
		return ID{}, err
	}
	if err := at.PutAccessRequest(ctx, p.Vault, r.Nonce, wire, r.Expiry); err != nil {
		return ID{}, err
	}
	return r.Nonce, nil
}

// AccessRequests syncs a vault's log and returns the stored requests of the vault as this holder checks them (AR-3).
// For open break-glass requests it records the holder's first sight (BG-4), persisted before the views are
// returned, and it drops first sights of the vault whose request expired.
func (e *Engine) AccessRequests(ctx context.Context, at AccessTransport, vault ID) ([]AccessRequestView, error) {
	var out []AccessRequestView
	err := e.run(ctx, func(w *ClientState) error {
		vs, err := e.accessViews(ctx, w, at, vault)
		out = vs
		return err
	})
	return out, err
}

// accessViews syncs the vault log, lists and checks the stored requests (see AccessRequests).
func (e *Engine) accessViews(ctx context.Context, w *ClientState, at AccessTransport, vault ID) ([]AccessRequestView,
	error) {
	v := e.vault(vault)
	if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
		return nil, err
	}
	list, err := at.ListAccessRequests(ctx, vault)
	if err != nil {
		return nil, err
	}
	now := e.now()
	// Pruning first also gives the operation a fresh list of first sights before seeBreakGlass inserts.
	w.BreakGlass = e.pruneBreakGlass(w.BreakGlass, v.log, now)
	out := make([]AccessRequestView, 0, len(list))
	for _, rec := range list {
		out = append(out, e.accessView(w, v.log, rec, now))
	}
	return out, nil
}

// accessView checks one stored request (AR-3) and records the first sight of an open break-glass request (BG-4).
func (e *Engine) accessView(w *ClientState, v *logs.VaultLog, rec AccessRecord, now uint64) AccessRequestView {
	view := AccessRequestView{Server: rec}
	r, err := e.verifyAccess(v, rec)
	if err != nil {
		view.Err = err
		return view
	}
	view.Request = r
	view.Status = access.Status(v, r, now)
	if view.Status != access.StatusOpen {
		return view
	}
	if r.Mode != access.ModeBreakGlass {
		return view
	}
	seen := e.seeBreakGlass(w, v, r, now)
	at, err := access.ReleaseTime(v, r, seen.Setup, seen.Seen)
	if err != nil {
		view.Status = access.StatusNoSetup // first seen under a setup that ended (BG-2, BG-4)
		return view
	}
	view.Setup, view.Seen, view.ReleaseAt = seen.Setup, seen.Seen, at
	return view
}

// verifyAccess checks a stored request against the validated vault log, the org log of the vault and the
// requester's account log (AR-3). The request id is its nonce (AR-2).
func (e *Engine) verifyAccess(v *logs.VaultLog, rec AccessRecord) (*access.Request, error) {
	ref := v.Owner().Org
	if ref == nil {
		return nil, access.ErrRequest // requests are for org-owned vaults only
	}
	o, err := e.org(*ref)
	if err != nil {
		return nil, err
	}
	r, err := access.ParseRequest(rec.Request)
	if err != nil {
		return nil, err
	}
	if r.Nonce != rec.ID {
		return nil, access.ErrRequest // listed under another id
	}
	if err := access.Member(o, r.Requester); err != nil {
		return nil, err // before the requester's log is fetched: a non-member's log is not readable anyway
	}
	rl, err := e.logOf(r.Requester.Account)
	if err != nil {
		return nil, err
	}
	return access.Verify(rec.Request, v, o, rl)
}

// logOf returns the own validated account log or another account's log, fetched and validated in this operation.
func (e *Engine) logOf(id ID) (*logs.AccountLog, error) {
	if id == e.ownAccount() {
		return e.cfg.Account.Log(), nil
	}
	return e.peer(id)
}

// seeBreakGlass returns the first-sight record of an open break-glass request, creating it with the own clock and
// the setup in force when the holder sees the request for the first time (BG-4). A record is never moved.
func (e *Engine) seeBreakGlass(w *ClientState, v *logs.VaultLog, r *access.Request, now uint64) BreakGlassSeen {
	h := r.Hash()
	if rec, ok := lookup(w.BreakGlass, h[:], breakGlassKey); ok {
		return rec
	}
	bg, _ := v.BreakGlass(r.Requester.Account) // the request is open: its setup is active
	rec := BreakGlassSeen{Request: h, Vault: v.Vault(), Responder: r.Requester.Account, Setup: bg.Seq, Seen: now,
		Expiry: r.Expiry}
	w.BreakGlass = upsert(w.BreakGlass, rec, breakGlassKey)
	return rec
}

// pruneBreakGlass drops the first sights of the vault of v whose request expired by the own clock (BG-4). A record
// whose setup ended stays until then: it keeps the request bound to that setup, so a later setup of the same
// responder does not revive it (BG-2).
func (e *Engine) pruneBreakGlass(list []BreakGlassSeen, v *logs.VaultLog, now uint64) []BreakGlassSeen {
	out := make([]BreakGlassSeen, 0, len(list))
	for _, rec := range list {
		if !doneBreakGlass(rec, v, now) {
			out = append(out, rec)
		}
	}
	return out
}

// doneBreakGlass reports whether a first sight of the vault of v is done (see pruneBreakGlass); records of other
// vaults are kept.
func doneBreakGlass(rec BreakGlassSeen, v *logs.VaultLog, now uint64) bool {
	return rec.Vault == v.Vault() && now >= rec.Expiry
}

// BreakGlassSeen returns the first-sight records this holder keeps (07 §2 breakglass).
func (e *Engine) BreakGlassSeen() []BreakGlassSeen { return e.State().BreakGlass }

// findAccess returns the view of the stored request with the given id.
func findAccess(vs []AccessRequestView, id ID) (AccessRequestView, error) {
	for _, v := range vs {
		if v.Server.ID == id {
			return v, nil
		}
	}
	return AccessRequestView{}, ErrNotFound
}

// ApproveAccess approves an open stored request of a vault the own account administers (15 AR-4): it appends a
// grant to the requester with the given role and until (0: permanent) that names the request, and deletes the
// request at the server. shown is the hash of the request that the user saw (requester, role, requested expiry, reason):
// another one under the same id is ErrConflict. This is also the fast path of break-glass (BG-7). A request the server does
// not list is ErrNotFound; a forged one its verification error; one that is not open the error of its status
// (access.ErrGranted, ErrExpired, …).
func (e *Engine) ApproveAccess(ctx context.Context, d *account.Device, at AccessTransport, vault, id ID, shown Hash,
	role logs.Role, until uint64) error {
	return e.run(ctx, func(w *ClientState) error {
		vs, err := e.accessViews(ctx, w, at, vault)
		if err != nil {
			return err
		}
		view, err := findAccess(vs, id)
		if err != nil {
			return err
		}
		if view.Err != nil {
			return view.Err
		}
		r := view.Request
		if err := access.Open(e.vault(vault).log, r, e.now()); err != nil {
			return err
		}
		h := r.Hash()
		if h != shown {
			// The requester chose the id and the server serves the request: only the hash names what was shown.
			return fmt.Errorf("%w: another request than the one shown", ErrConflict)
		}
		share := Share{Account: r.Requester.Account, Role: role, Until: until, Request: &h}
		if err := e.grantContacts(ctx, w, d, vault, []Share{share}); err != nil {
			return err
		}
		_ = at.DeleteAccessRequest(ctx, vault, id) // a request left behind shows as granted (AR-3)
		return nil
	})
}

// DenyAccess deletes a stored request of a vault (15 AR-5). A denial is not signed: the server can drop a request
// anyway.
func (e *Engine) DenyAccess(ctx context.Context, at AccessTransport, vault, id ID) error {
	return at.DeleteAccessRequest(ctx, vault, id)
}

// SetupBreakGlass designates a member of the vault's org as break-glass responder of a vault the own account
// administers (15 BG-1): a breakglass entry with role, waiting period and duration (seconds). The responder becomes
// a contact (tofu unless pinned, PN-1), so that the release can be granted. A vault that is not org-owned, or a
// responder that was never a member of the org, is ErrInvalid; the log rules decide the rest (logs.ErrMalformed,
// logs.ErrUnauthorised with rule BG-1).
func (e *Engine) SetupBreakGlass(ctx context.Context, d *account.Device, vault, responder ID, role logs.Role, wait,
	duration uint64) error {
	return e.run(ctx, func(w *ClientState) error {
		v := e.vault(vault)
		if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
			return err
		}
		ref := v.log.Owner().Org
		if ref == nil {
			return ErrInvalid
		}
		o, err := e.org(*ref)
		if err != nil {
			return err
		}
		m, ok := o.Member(responder)
		if !ok {
			return ErrInvalid
		}
		if _, err := e.contact(w, responder); err != nil {
			return err
		}
		return e.vaultEntry(ctx, w, d, vault, logs.TypeBreakGlass, logs.BreakGlassBody{Responder: m.Ref, Role: role,
			Wait: wait, Duration: duration})
	})
}

// EndBreakGlass ends the break-glass setup of a responder in a vault the own account administers (15 BG-2): the
// veto. No honest admin client releases a request of that setup afterwards.
func (e *Engine) EndBreakGlass(ctx context.Context, d *account.Device, vault, responder ID) error {
	return e.run(ctx, func(w *ClientState) error {
		if err := e.syncVaultLog(ctx, w, vault, e.vault(vault)); err != nil {
			return err
		}
		return e.vaultEntry(ctx, w, d, vault, logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: responder})
	})
}

// vaultEntry appends one entry without follow-ups to a vault log synced in this operation: built on a scratch copy
// and validated there before it is uploaded.
func (e *Engine) vaultEntry(ctx context.Context, w *ClientState, d *account.Device, vault ID, typ string,
	body any) error {
	identity, err := writerOf(d)
	if err != nil {
		return err
	}
	scratch, err := e.scratchVault(vault)
	if err != nil {
		return err
	}
	c := e.change(scratch, e.replayedOrgRef(scratch), identity)
	c.add(typ, body)
	if c.err != nil {
		return c.err
	}
	return e.upload(ctx, w, c)
}

// ReleaseBreakGlass releases, in a vault the own account administers, every stored break-glass request whose
// waiting period has passed on this holder's own clock since its own first sight, while the setup it saw first is
// still in force at the head of the freshly synced vault log (15 BG-4, BG-5): a grant with the setup's role, until
// = now + the setup's duration and the request's hash. It deletes released requests at the server and returns the
// releases. Requests that may not be released yet are left alone (AccessRequests shows them).
func (e *Engine) ReleaseBreakGlass(ctx context.Context, d *account.Device, at AccessTransport, vault ID) (
	[]BreakGlassRelease, error) {
	var out []BreakGlassRelease
	err := e.run(ctx, func(w *ClientState) error {
		vs, err := e.accessViews(ctx, w, at, vault)
		if err != nil {
			return err
		}
		for _, view := range vs {
			rel, ok, err := e.release(ctx, w, d, vault, view)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			out = append(out, rel)
			_ = at.DeleteAccessRequest(ctx, vault, view.Server.ID) // a request left behind shows as granted
		}
		return nil
	})
	return out, err
}

// release releases one break-glass request if BG-5 allows it now. The vault log is synced (with the vault's keys,
// which the grant needs) immediately before the decision, and the grant is built on that copy.
func (e *Engine) release(ctx context.Context, w *ClientState, d *account.Device, vault ID, view AccessRequestView) (
	BreakGlassRelease, bool, error) {
	if view.Setup == 0 {
		return BreakGlassRelease{}, false, nil // not an open break-glass request
	}
	if err := e.loadVaultKeys(ctx, w, d, vault); err != nil {
		return BreakGlassRelease{}, false, err
	}
	v := e.vault(vault).log
	r := view.Request
	h := r.Hash()
	now := e.now()
	if access.MayRelease(v, r, view.Setup, view.Seen, now) != nil {
		return BreakGlassRelease{}, false, nil
	}
	bg, _ := v.BreakGlass(r.Requester.Account) // in force: MayRelease checked it
	rel := BreakGlassRelease{Responder: r.Requester.Account, Request: h, Until: now + bg.Duration}
	// The responder's log was validated by verifyAccess in this operation. No user acts here, so it becomes no contact
	// (02 PN-1): another admin named it, and an accepted owner's vaults are used without a question (05 SH-11).
	share := Share{Account: rel.Responder, Role: bg.Role, Until: rel.Until, Request: &h}
	if err := e.grantLoaded(ctx, w, d, vault, []Share{share}); err != nil {
		return BreakGlassRelease{}, false, err
	}
	return rel, true, nil
}
