package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Gossip parameters (07 §7).
const (
	labelGossip = "state-gossip"
	// GossipInterval is the minimum time between two uploads of a device (XC-1), in seconds.
	GossipInterval = 3600
	// UnseenAfter is the time after which a device whose gossip was not seen is reported (XC-4), in seconds.
	UnseenAfter = 7 * 24 * 3600
	// MaxGossipRecord bounds an encoded gossip record before it is decoded.
	MaxGossipRecord = 128 << 10
)

// GossipRecord is a stored gossip upload (07 §7 XC-1): the uploading authority, the AK epoch and counter (they are
// the associated data, so they travel in clear) and CAEAD(AK_e, "state-gossip", {account, authority, epoch,
// counter}, CBOR{logs, heads, time}).
type GossipRecord struct {
	Authority ID     `cbor:"authority"`
	Epoch     uint64 `cbor:"epoch"`
	Counter   uint64 `cbor:"counter"`
	Sealed    []byte `cbor:"sealed"`
}

type gossipAD struct {
	Account   ID     `cbor:"account"`
	Authority ID     `cbor:"authority"`
	Epoch     uint64 `cbor:"epoch"`
	Counter   uint64 `cbor:"counter"`
}

// gossipPayload is the plaintext of a gossip record.
type gossipPayload struct {
	Logs  Logs        `cbor:"logs"`
	Heads []HeadRef   `cbor:"heads"`
	Time  uint64      `cbor:"time"`
	Tlog  *GossipTree `cbor:"tlog,omitempty"` // the device's transparency view (XC-5, 20 TL-6)
}

// Encode returns the canonical encoding of the record.
func (g *GossipRecord) Encode() []byte { return must(cbor.Marshal(g)) }

// DecodeGossipRecord decodes a gossip record strictly. Failures are ErrMalformed.
func DecodeGossipRecord(b []byte) (*GossipRecord, error) {
	if len(b) > MaxGossipRecord {
		return nil, ErrMalformed
	}
	var g GossipRecord
	if err := cbor.Unmarshal(b, &g); err != nil {
		return nil, ErrMalformed
	}
	return &g, nil
}

// decodeGossipPayload decodes the plaintext of a gossip record strictly (sorted lists).
func decodeGossipPayload(b []byte) (*gossipPayload, error) {
	var p gossipPayload
	if err := cbor.Unmarshal(b, &p); err != nil {
		return nil, ErrMalformed
	}
	if err := checkShared(&p.Logs, nil, nil, nil); err != nil {
		return nil, ErrMalformed
	}
	if !ascending(p.Heads, func(r HeadRef) []byte { return r.Vault[:] }) {
		return nil, ErrMalformed
	}
	return &p, nil
}

func gossipKey(g GossipSeen) []byte { return g.Authority[:] }

// headRefs returns the 07 §2 head references of the head states.
func headRefs(hs []HeadState) []HeadRef {
	out := make([]HeadRef, 0, len(hs))
	for _, h := range hs {
		out = append(out, HeadRef{Vault: h.Vault, Seq: h.Seq, Hash: h.Hash})
	}
	return out
}

// PublishGossip uploads this holder's high-water marks and heads, sealed under AK_epoch (XC-1). It uploads at most
// once per GossipInterval and reports whether it did.
func (e *Engine) PublishGossip(ctx context.Context, ak crypto.Secret, epoch uint64) (bool, error) {
	own, ok := lookup(e.st.Gossip, e.cfg.Holder[:], gossipKey)
	now := e.now()
	if ok {
		if !elapsed(own.Seen, GossipInterval, now) {
			return false, nil
		}
	}
	err := e.run(ctx, func(w *ClientState) error {
		counter := own.Counter + 1
		ad := must(cbor.Marshal(gossipAD{Account: w.Account.Account, Authority: e.cfg.Holder, Epoch: epoch, Counter: counter}))
		pt := must(cbor.Marshal(gossipPayload{Logs: w.Logs, Heads: headRefs(w.Heads), Time: now, Tlog: viewRef(w)}))
		ct, err := crypto.CAEADSeal(ak, labelGossip, ad, pt)
		if err != nil {
			return ErrInvalid
		}
		rec := GossipRecord{Authority: e.cfg.Holder, Epoch: epoch, Counter: counter, Sealed: ct}
		if err := e.cfg.Transport.PutGossip(ctx, rec.Encode()); err != nil {
			return err
		}
		w.Gossip = upsert(w.Gossip, GossipSeen{Authority: e.cfg.Holder, Counter: counter, Seen: now}, gossipKey)
		return nil
	})
	return err == nil, err
}

// CheckGossip fetches the gossip of the account's devices and compares it with this holder's state (XC-2): a
// higher position elsewhere is fetched and validated (a position the server then does not serve is ErrRollback),
// the same position with another hash is ErrFork. Gossip is a hint (XC-3): records that are malformed, from an
// authority that is not an active device of the account, under another AK epoch, with a counter already seen, or
// that do not open are ignored. A head of another device that is older than this holder's is not compared (the
// other device detects a divergence when it sees this holder's gossip). A vault that waits (compare) is left out and
// stops nothing else; the record does not count as seen then, so the next check compares it again. Uncompared names
// these vaults.
func (e *Engine) CheckGossip(ctx context.Context, ak crypto.Secret, epoch uint64) error {
	return e.run(ctx, func(w *ClientState) error {
		e.uncompared = nil
		raw, err := e.cfg.Transport.GetGossip(ctx)
		if err != nil {
			return err
		}
		for _, b := range raw {
			rec, p, ok := e.openGossip(w, b, ak, epoch)
			if !ok {
				continue
			}
			waits, err := e.compare(ctx, w, p.Logs, p.Heads)
			if err != nil {
				return err
			}
			if err := e.compareGossipTree(ctx, w, p.Tlog); err != nil {
				return err
			}
			if len(waits) > 0 {
				continue
			}
			w.Gossip = upsert(w.Gossip, GossipSeen{Authority: rec.Authority, Counter: rec.Counter, Seen: e.now()}, gossipKey)
		}
		return nil
	})
}

// Uncompared returns the vaults that the last CheckGossip or MergeHandover left out because they wait (vaultWaits).
func (e *Engine) Uncompared() []ID { return slices.Clone(e.uncompared) }

// openGossip decodes and opens one record of another active device of the account (XC-3 filters).
func (e *Engine) openGossip(w *ClientState, b []byte, ak crypto.Secret, epoch uint64) (*GossipRecord, *gossipPayload, bool) {
	rec, err := DecodeGossipRecord(b)
	if err != nil {
		return nil, nil, false
	}
	if !e.otherDevice(rec.Authority) {
		return nil, nil, false
	}
	if rec.Epoch != epoch {
		return nil, nil, false
	}
	if seen, ok := lookup(w.Gossip, rec.Authority[:], gossipKey); ok {
		if rec.Counter <= seen.Counter {
			return nil, nil, false
		}
	}
	ad := must(cbor.Marshal(gossipAD{Account: w.Account.Account, Authority: rec.Authority, Epoch: rec.Epoch, Counter: rec.Counter}))
	pt, err := crypto.CAEADOpen(ak, labelGossip, ad, rec.Sealed)
	if err != nil {
		return nil, nil, false
	}
	p, err := decodeGossipPayload(pt)
	if err != nil {
		return nil, nil, false
	}
	return rec, p, true
}

// otherDevice reports whether id is an active device authority of the own account other than the holder.
func (e *Engine) otherDevice(id ID) bool {
	if id == e.cfg.Holder {
		return false
	}
	a, ok := e.cfg.Account.Log().Authority(id)
	if !ok {
		return false
	}
	if a.Removed {
		return false
	}
	return a.Kind == logs.AuthorityDevice
}

// Unseen returns the active device authorities of the account (other than the holder) whose gossip has not been
// seen for UnseenAfter seconds, or never (XC-4: the server may be withholding them).
func (e *Engine) Unseen() []ID {
	var out []ID
	now := e.now()
	for _, a := range e.cfg.Account.Log().Authorities() {
		if !e.otherDevice(a.ID) {
			continue
		}
		g, ok := lookup(e.st.Gossip, a.ID[:], gossipKey)
		if !ok {
			out = append(out, a.ID)
			continue
		}
		if elapsed(g.Seen, UnseenAfter, now) {
			out = append(out, a.ID)
		}
	}
	return out
}

// elapsed reports whether interval seconds passed since a time this holder recorded on its own clock. A recorded time
// more than tlog.MaxAhead after now was written while the clock ran ahead: it counts as passed, so that one wrong
// clock reading does not suspend a check until the clock reaches it (07 XC-1). A smaller lead is an ordinary clock
// correction and only delays by that much. The waiting periods of first sights (15 BG-4, 12 EA-14) do not use it:
// there a wrong clock may delay a release but must never bring one forward.
func elapsed(at, interval, now uint64) bool {
	if tlog.Ahead(at, now) {
		return true
	}
	return now >= at+interval
}

// compare brings this holder up to the positions another device reported (gossip, XC-2) or handed over (HO-1):
// every higher position is fetched and validated; a position that is then not in the validated copy is a rollback
// or a fork. A vault that waits (vaultWaits) is left out of the rest of the comparison and returned.
func (e *Engine) compare(ctx context.Context, w *ClientState, l Logs, heads []HeadRef) ([]ID, error) {
	var waits []ID
	if err := e.reachAccount(ctx, w, l.Account); err != nil {
		return nil, err
	}
	for _, h := range l.Orgs { // before the vaults: the log of an org-owned vault references its org log (VL-7)
		if err := e.reachOrgLog(ctx, w, h); err != nil {
			return nil, err
		}
	}
	reach := func(vault ID, fn func() error) error {
		if slices.Contains(waits, vault) {
			return nil
		}
		err := fn()
		if !vaultWaits(err) {
			return err
		}
		waits = append(waits, vault)
		if !slices.Contains(e.uncompared, vault) {
			e.uncompared = append(e.uncompared, vault)
		}
		return nil
	}
	for _, h := range l.Vaults {
		if err := reach(h.ID, func() error { return e.reachVaultLog(ctx, w, h) }); err != nil {
			return nil, err
		}
	}
	for _, h := range heads {
		if err := reach(h.Vault, func() error { return e.reachHead(ctx, w, h) }); err != nil {
			return nil, err
		}
	}
	return waits, nil
}

// vaultWaits reports whether a vault cannot be compared yet through no fault of the server's positions: its log or heads
// wait for an anchor (AN-1), the envelope with its key has not arrived (SH-9), or the log of an account it references
// stops at that account's pin (FR-12, PN-3) until the user decides. Its own sync reports the same.
func vaultWaits(err error) bool {
	if errors.Is(err, logs.ErrAnchorPending) {
		return true
	}
	if errors.Is(err, ErrNoKey) {
		return true
	}
	var stop peerStop
	return errors.As(err, &stop)
}

func (e *Engine) reachAccount(ctx context.Context, w *ClientState, target LogRef) error {
	if isZero(target) {
		return nil
	}
	if target.Seq >= e.cfg.Account.Log().Len() {
		if err := e.catchUp(ctx, w); err != nil {
			return err
		}
	}
	return contains(e.cfg.Account.Log(), target)
}

// reachVaultLog brings a vault log up to a reported position. A vault log the server refuses to serve to the account
// (refused: it is no longer a member, 05 §9) is not compared: the account cannot read the vault, so there is no
// state to roll back; the reported position becomes the high-water mark if it is higher (a floor for a later sync,
// FR-1; equal seqs with other hashes are ErrFork). A vault that another device uses but whose owner is not accepted
// here (05 SH-11) is not compared either; once it is accepted, the next gossip compares it.
func (e *Engine) reachVaultLog(ctx context.Context, w *ClientState, target LogHWM) error {
	v := e.vault(target.ID)
	if target.HWM.Seq >= v.log.Len() {
		err := e.syncVaultLog(ctx, w, target.ID, v)
		if refused(err, vaultLog(target.ID)) {
			return floor(&w.Logs.Vaults, target)
		}
		if errors.Is(err, ErrNotAccepted) {
			return nil // not used here: it takes no room in the state (05 SH-11)
		}
		if errors.Is(err, logs.ErrAnchorPending) {
			return pendingAt(v.log, target.HWM, err)
		}
		if err != nil {
			return err
		}
	}
	return contains(v.log, target.HWM)
}

// pendingAt returns pending, the state of a vault log that waits for an anchor, unless the copy that was read holds
// another entry at the reported position: that is a fork at once.
func pendingAt(l *logs.VaultLog, target LogRef, pending error) error {
	if err := contains(l, target); errors.Is(err, ErrFork) {
		return err
	}
	return pending
}

// reachOrgLog brings an org log up to a reported position, as reachVaultLog. The position also becomes a floor when
// this holder has no pin for the org (PN-4: it does not validate the log yet), while the account is only invited
// (ErrInvited) and while the served log waits for an anchor (AN-1: it is used only up to it; the sync that ends the wait
// must hold the position).
func (e *Engine) reachOrgLog(ctx context.Context, w *ClientState, target LogHWM) error {
	id := orgLog(target.ID)
	pin, pinned := lookup(w.Orgs, target.ID[:], orgKey)
	if !pinned {
		return floor(&w.Logs.Orgs, target)
	}
	o, ok := e.orgs[target.ID]
	if !ok || target.HWM.Seq >= o.Len() {
		var err error
		o, err = e.syncOrg(ctx, w, target.ID)
		if refused(err, id) {
			return floor(&w.Logs.Orgs, target)
		}
		if errors.Is(err, logs.ErrAnchorPending) || errors.Is(err, ErrInvited) {
			return floor(&w.Logs.Orgs, target)
		}
		if err != nil {
			return err
		}
	}
	err := e.invited(ctx, pin.Org, contains(o, target.HWM))
	if err != nil && !errors.Is(err, ErrInvited) {
		return err
	}
	return floor(&w.Logs.Orgs, target) // a copy that was read before may wait for an anchor beyond the mark
}

// floor keeps the higher of the own and a reported position of an org or vault log as the high-water mark (FR-1).
func floor(marks *[]LogHWM, target LogHWM) error {
	merged, err := mergeHWM(*marks, target)
	if err != nil {
		return err
	}
	*marks = merged
	return nil
}

// reachHead brings a vault's head chain up to a reported head (HO-1, XC-2). A vault the server refuses to the account,
// or an org vault whose policy requires an IdP login this holder does not hold (24 IP-17), is not compared: no key
// is loaded and no head accepted.
func (e *Engine) reachHead(ctx context.Context, w *ClientState, target HeadRef) error {
	v := e.vault(target.Vault)
	if behind(v.state, target.Seq) {
		err := e.keysFor(ctx, w, target.Vault)
		if refused(err, vaultLog(target.Vault)) {
			return nil // the vault cannot be read: no head to compare (see reachVaultLog)
		}
		if errors.Is(err, ErrNotAccepted) {
			return nil // as in reachVaultLog
		}
		if errors.Is(err, ErrIdPLogin) {
			return nil // no login yet (24 IP-17): no keys were loaded; the heads follow after the login (HO-1)
		}
		if err != nil {
			return err
		}
		_, err = e.syncVault(ctx, w, target.Vault)
		if errors.Is(err, ErrStateTooLarge) {
			return nil // no room for the vault on this device (CS-22); its own sync reports it
		}
		if errors.Is(err, ErrNoKey) && e.lostVault(v.log) {
			return nil // the validated log removed the account: it cannot read the vault, whoever the server serves
		}
		if err != nil {
			return err
		}
	}
	cur, has := v.state.Head()
	if !has {
		return errNoHead
	}
	if cur.Seq < target.Seq {
		return errNoHead
	}
	if cur.Seq > target.Seq {
		return nil
	}
	if cur.Hash != items.Hash(target.Hash) {
		return ErrFork
	}
	return nil
}

// lostVault reports whether the validated log of a vault gives the own account no role at its usable head.
func (e *Engine) lostVault(l *logs.VaultLog) bool {
	r, _ := l.RoleAt(e.ownAccount(), l.Head()) // the head is usable
	return r == logs.RoleNone
}

// keysFor loads the keys of a vault whose heads a handover or gossip comparison must accept (OI-41, HO-1, XC-2):
// heads are accepted only with their blobs opened (HD-7, IT-1…IT-6), so a device paired after the account joined or
// created vaults other than the personal one needs their TKs first (keyring wraps and envelopes, LoadVaultKeys). A
// replica that is not an account.Device (a machine or verifier) has no keys to load; an empty log has none, and a
// vault whose every epoch of the synced log has a key is not loaded again.
func (e *Engine) keysFor(ctx context.Context, w *ClientState, vault ID) error {
	if err := e.syncVaultLog(ctx, w, vault, e.vault(vault)); err != nil {
		return err
	}
	return e.missingKeys(ctx, w, vault)
}

// missingKeys loads the keys of a vault if the synced copy of its log has an epoch without one (keysFor).
func (e *Engine) missingKeys(ctx context.Context, w *ClientState, vault ID) error {
	d, isDevice := e.cfg.Account.(*account.Device)
	if !isDevice {
		return nil
	}
	v := e.vault(vault)
	if v.log.Len() == 0 {
		return nil // no log, no keys: the head chain is then compared with nothing (ErrRollback)
	}
	if e.keys.complete(v.log) {
		return nil
	}
	return e.loadVaultKeys(ctx, w, d, vault)
}

// behind reports whether a vault state has no head or one older than seq.
func behind(s *items.VaultState, seq uint64) bool {
	cur, has := s.Head()
	if !has {
		return true
	}
	return cur.Seq < seq
}
