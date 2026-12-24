package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Records the CLI keeps in vaults (cmd/symbolon vaults.go, share_cmds.go): items tagged "symbolon:…" are
// directory records, never shown as items. The desktop app reads the directory of secrets vaults and the names of
// shared vaults; it writes neither (OI-73).
const (
	recordPrefix = "symbolon:"
	dirTag       = "symbolon:vault"
	dirLabel     = "vault-id"
	vaultNameTag = "symbolon:vault-name"
	maxFavorites = 4096
)

// key names an item: vault and item id.
type key struct{ vault, item logs.ID }

// entry is an item at the accepted head: its revision and plaintext. A plaintext outside the schema of this client
// (IT-9, IT-13) is kept as an empty plaintext of type "": it is listed as unsupported and never interpreted.
type entry struct {
	key
	rev   *items.Revision
	plain *items.Plain
}

// vaultInfo is a vault the device reads.
type vaultInfo struct {
	id       logs.ID
	name     string
	section  string
	shared   bool
	members  int
	writable bool
}

// session is an unlocked device: keys, engine, connection and the decrypted index (kept in memory only, CS-6).
type session struct {
	app       *App
	rec       *record
	ps, kek   crypto.Secret
	sk        crypto.Secret
	d         *account.Device
	eng       *sync.Engine
	ask       func(*sync.BrokenHeadsError) bool // asks about a damaged chain (asking); nil: the user started nothing
	conn      Conn
	guard     *devicelayer.RelayGuard // the engine's transport: conn with the check of approved proposals (admin.go)
	vaults    []*vaultInfo
	unsynced  []logs.ID // granted or listed vaults that the last sync could not read (anchorVaults)
	entries   map[key]*entry
	favorites map[key]bool
	// checks are the sealed checks of the security keys in the record (07 KS-9), loaded by checkKeys.
	checks map[logs.Hash]keyCheck
	// unchecked are the entries enrolled before the checks of KS-14c existed (from the sealed copy).
	unchecked map[logs.Hash]bool
	// anchors maps an authority entry to the anchor of the same key, deviceOnly marks the anchors the user keeps a
	// lock of this device only (from the sealed copy, 07 KS-14f).
	anchors    map[logs.Hash]logs.Hash
	deviceOnly map[logs.Hash]bool
	recent     []key
	// former holds opened entries of vaults that this session does not read any more (keepLost, 05 RV-9).
	former map[key]*entry
	// stopped are the vaults that contradict their log; they are read-only (stopped.go, 04 HD-11).
	stopped map[logs.ID]sync.Contradiction
	// opened holds the entries read during one refresh by blob hash (nil for a tombstone), so that the personal
	// vault, read for the directory and again for the index, is decrypted and decoded once (OI-85); nil outside a
	// refresh, so that no old revision outlives it.
	opened map[items.Hash]*entry
	// report and findings are the health check of the index without network, computed on first use after a rebuild
	// (healthReport, OI-85): an unlock that only serves autofill never runs it.
	report   *health.Report
	findings map[key]*health.Finding
	// icons is the opened icon file (spec/19 IC-11), loaded on first use; iconsRefreshed the last refresh (IC-8).
	icons          *icons.Cache
	iconsRefreshed time.Time
	reanchor       bool // a resumed rotation waits for its re-anchoring (devices.go)
	// local is the cause (unreachable server, fork) while the session reads the device's own copies; nil online
	// (offline.go, 07 CS-18). offline keeps the offline copy of an online session.
	local    error
	offline  *devicelayer.OfflineCopy
	settings Settings       // the device-local settings (settings.go)
	autoType autoTypeState  // the Auto-Type switch and sequences (autotype.go)
	breach   *health.Report // the report with the breach check, until the index changes
	// gen counts the index rebuilds and setting changes: a breach check that ran meanwhile is discarded (settings.go).
	gen uint64
	// health is the opened health file of the breach check (10 HE-22), loaded on first use; breachCancel stops a
	// running check at the lock.
	health       *health.Cache
	breachCancel context.CancelFunc
	// shown holds, per org, the proposals the last admin view showed (their relay payloads): only those are approved.
	shown map[logs.ID]map[logs.ID][]byte
	// codes is an unsigned recovery-code set waiting for a code typed back (recovery.go); nil without one.
	codes *pendingCodes
	// confirm is the head confirmation of this device that waits for another device (confirm.go); nil without one.
	confirm *confirmWait
	// pairRequest is a pairing request this device verified and shows until the user approves or declines it
	// (mobile.go, 05 PR-10); nil without one.
	pairRequest *account.PairingRequest
	// released holds, per org, the waiting entries that the last admin view showed (release.go).
	released map[logs.ID]sync.Release
	// pending are the shared vaults that wait for the acceptance of their owner, as the last sync found them; waiting
	// counts those with a real offer, up to a page (moreWaiting: there may be more). offered are the owners that
	// getWaitingVaults showed: only those are accepted (consent.go, 05 SH-11).
	pending     []logs.ID
	waiting     int
	moreWaiting bool
	offered     map[logs.ID]logs.AccountRef
	// alerts is the notification area's state (alerts.go).
	alerts alertState
}

// wipe drops the key material that this package holds itself (07 KS-5); the rest becomes unreachable with the
// session.
func (s *session) wipe() {
	if s.breachCancel != nil {
		s.breachCancel()
	}
	s.dropCodes()
	s.stopConfirmation()
	s.ps.Wipe()
	s.kek.Wipe()
	s.sk.Wipe()
	s.entries, s.former, s.report, s.findings = nil, nil, nil, nil
}

func (s *session) personal() logs.ID {
	pv, _ := s.d.Log().PersonalVault()
	return pv
}

// refresh syncs the account log, identity and keyring, the personal vault, the secrets vaults of the directory and
// the vaults shared with the account, publishes gossip and rebuilds the index. A secrets or shared vault that
// fails is reported in failed and left out; a failure of the account log or the personal vault fails the sync.
// Online it also runs the account maintenance shared with the CLI (internal/devicelayer, OI-73): pending
// revocations (RV-5), a pending rotation (AL-5), sharing follow-ups (SH-9), org pins from the records (PN-4), org
// anchors and vault anchors an interrupted re-anchoring left (AN-2, RV-2a), the access follow-ups of a vault admin
// (15 TG-6, BG-5, OI-151) and the transparency scan when it is due (20 TL-3b), and it looks for sign-ins the account log
// does not list (05 RV-8) and for emergency requests (12 EA-22). A vault whose owner the user did not accept is left out
// and counted (05 SH-11). A local session (07 CS-18) reads the
// offline copy and writes nothing: no maintenance, no gossip, no device record.
func (s *session) refresh(ctx context.Context) (failed []logs.ID, err error) {
	s.opened = map[items.Hash]*entry{}
	defer func() { s.opened = nil }()
	online := s.local == nil
	if _, err := s.eng.SyncAccount(ctx); err != nil {
		return nil, err
	}
	l := s.layer()
	if online {
		l.ResumeRevocations(ctx) // 05 RV-5, OI-140
	}
	if err := s.eng.LoadIdentity(ctx, s.d); err != nil {
		return nil, err
	}
	if err := l.LoadKeyring(ctx); err != nil { // 05 RB-6; only a writable device writes
		return nil, err
	}
	if err := l.CompleteRotation(ctx); err != nil { // AL-5; only a writable device
		return nil, err
	}
	l.ResumeSharing(ctx) // SH-9; only a writable device
	if _, err := s.eng.SyncVault(ctx, s.personal()); err != nil {
		return nil, err
	}
	personal := s.read(s.personal()) // read once: the directory and the org records
	orgs := orgsIn(personal)
	l.Orgs = func() ([]devicelayer.Org, error) { return orgs, nil }
	if online {
		if err := l.PinOrgs(ctx); err != nil { // PN-4, OI-83
			return nil, err
		}
	}
	// A rotation this session made or resumed re-anchors everything after the refresh (reanchorPending); otherwise
	// the personal vault, the org logs and the vaults that wait for the own anchor get it here (AN-2, RV-2a; org logs
	// before the vaults, only a writable device).
	anchor := !s.reanchor
	if anchor {
		l.ResumePersonalAnchor(ctx)
		l.ResumeOrgAnchors(ctx)
	}
	s.alerts.settle = nil
	if pending, _ := s.eng.OwesRotation(s.personal()); pending { // LoadKeyring could not complete it
		s.alerts.settle = append(s.alerts.settle, settleFailure{vault: s.personal(), err: sync.ErrRotationPending})
	}
	vaults := []*vaultInfo{s.info(s.personal(), "Persönlich", "personal")}
	dir := directory(personal)
	for _, v := range dir {
		err := s.syncVault(ctx, v.id)
		if errors.Is(err, logs.ErrAnchorPending) && anchor {
			err = l.AnchorVault(ctx, v.id) // AN-1; only a writable device
		}
		if err != nil {
			failed = append(failed, v.id)
			if s.stops(ctx, v.id, err) {
				vaults = append(vaults, s.info(v.id, v.name, "secrets"))
				continue
			}
			s.owes(v.id, err)
			continue
		}
		delete(s.stopped, v.id)
		if anchor {
			s.settle(ctx, l, v.id) // 05 RV-7, 04 HD-10; only a writable device
		}
		vaults = append(vaults, s.info(v.id, v.name, "secrets"))
	}
	var pending []logs.ID
	shared, err := s.guard.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range shared {
		if known(vaults, m.ID) {
			continue
		}
		if slices.Contains(failed, m.ID) {
			continue // a secrets vault of the directory that failed above
		}
		ok, err := l.RefreshShared(ctx, m.ID, anchor)
		if waits(err) { // 05 SH-11: not used and not a failure; the app lists it apart (consent.go)
			pending = append(pending, m.ID)
			continue
		}
		if err != nil {
			failed = append(failed, m.ID)
			if s.stops(ctx, m.ID, err) {
				vaults = append(vaults, s.sharedInfo(m.ID))
				continue
			}
			s.owes(m.ID, err)
			continue
		}
		delete(s.stopped, m.ID)
		if ok {
			if anchor {
				s.settle(ctx, l, m.ID)
			}
			vaults = append(vaults, s.sharedInfo(m.ID))
		}
	}
	unsynced := slices.Clone(failed)
	if !online {
		s.rebuild(vaults)
		s.unsynced = unsynced
		return failed, nil
	}
	s.countWaiting(ctx, l, pending)
	s.checkRegistrations(ctx) // 05 RV-8
	s.checkEmergency(ctx)     // 12 EA-20, EA-22
	ids := make([]logs.ID, 0, len(vaults))
	for _, v := range vaults[1:] { // the vaults the account may administer: not the personal vault
		if !s.halted(v.id) {
			ids = append(ids, v.id)
		}
	}
	if err := s.recordFollowups(l.AccessFollowups(ctx, s.conn, ids)); err != nil { // 15 TG-6, BG-5, BG-6, OI-151
		return failed, err
	}
	if s.eng.TransparencyDue() { // 20 TL-3b
		s.scanTransparency(ctx)
	}
	if err := s.gossip(ctx); err != nil {
		return failed, err
	}
	for _, v := range s.eng.Uncompared() { // it waits for another member or device (07 XC-2)
		if !slices.Contains(failed, v) {
			failed = append(failed, v)
		}
	}
	s.rebuild(vaults)
	s.unsynced = unsynced
	return failed, s.save()
}

func known(vs []*vaultInfo, id logs.ID) bool {
	return slices.ContainsFunc(vs, func(v *vaultInfo) bool { return v.id == id })
}

// syncVault loads the keys of a vault from the keyring (TK-2) and syncs it (SY-4).
func (s *session) syncVault(ctx context.Context, v logs.ID) error {
	if _, err := s.eng.LoadVaultKeys(ctx, s.d, v); err != nil {
		return err
	}
	_, err := s.eng.SyncVault(ctx, v)
	return err
}

// gossip runs the head cross-check between own devices (07 §7); only confirmed devices take part.
func (s *session) gossip(ctx context.Context) error {
	if s.d.Status() != account.StatusConfirmed {
		return nil
	}
	if err := s.eng.CheckGossip(ctx, s.d.AK(), s.d.AKEpoch()); err != nil {
		return err
	}
	_, err := s.eng.PublishGossip(ctx, s.d.AK(), s.d.AKEpoch())
	return err
}

// save writes the device record with the current saved device state (fresh wraps every time).
func (s *session) save() error {
	s.rec.Saved = sealSaved(s.kek, s.rec.Authority, s.d.Saved().Encode())
	return s.app.saveRecord(s.rec)
}

// info describes a vault of the account itself.
func (s *session) info(v logs.ID, name, section string) *vaultInfo {
	return &vaultInfo{id: v, name: name, section: section, writable: s.canWrite(v)}
}

// sharedInfo describes a vault shared with the account: its name record, owner kind and members.
func (s *session) sharedInfo(v logs.ID) *vaultInfo {
	vl := s.eng.VaultLog(v)
	section := "family"
	if vl.Owner().Org != nil {
		section = "team"
	}
	members := 0
	for _, p := range vl.Active() {
		if p.Principal.Machine == nil {
			members++
		}
	}
	name := v.String()[:8]
	for _, e := range s.read(v) {
		if hasTag(e.plain, vaultNameTag) {
			name = e.plain.Title
		}
	}
	return &vaultInfo{id: v, name: name, section: section, shared: true, members: members, writable: s.canWrite(v)}
}

// canWrite reports whether this device may write items of a vault: confirmed (UC-2), not forked (FR-4) and a
// writer of the vault log, which does not contradict the items (HD-11).
func (s *session) canWrite(v logs.ID) bool {
	if s.writable() != nil {
		return false
	}
	if s.halted(v) {
		return false
	}
	return s.eng.VaultLog(v).CanWrite(s.d.Log().Account(), s.eng.VaultLog(v).Head()) == nil
}

// writable refuses writes on an unconfirmed device (UC-2), after a fork (FR-4) and in a local session (07 CS-18).
func (s *session) writable() error {
	if s.d.Status() != account.StatusConfirmed {
		return logs.ErrUnconfirmed
	}
	if s.d.Forked() {
		return logs.ErrFork
	}
	if s.local != nil {
		return devicelayer.ErrOffline
	}
	return nil
}

// read opens every accepted item of a vault (tombstones left out). It is called only for vaults synced in this
// session, whose accepted blobs the engine holds and verified (HD-7), so opening them cannot fail; of a stopped vault
// (stopped.go) the items are left out whose content this device does not hold. A plaintext outside the schema is kept as
// an unsupported item.
func (s *session) read(v logs.ID) []*entry {
	var out []*entry
	for _, t := range s.eng.VaultState(v).Triples() {
		e, seen := s.opened[t.Blob]
		if !seen {
			e = s.open(v, t)
		}
		if e != nil {
			out = append(out, e)
		}
	}
	return out
}

// open opens one accepted item; nil for a tombstone (and for what read leaves out). During a refresh it remembers the
// result by blob hash: a blob is immutable and its hash names it, so a second read of the same accepted revision gets
// the same entry.
func (s *session) open(v logs.ID, t items.Triple) *entry {
	rev, err := s.eng.Open(v, logs.ID(t.Item))
	if s.halted(v) {
		if err != nil {
			return nil
		}
	}
	invariant(err)
	var e *entry
	if !rev.IsTombstone() {
		p, err := rev.Plain()
		if err != nil {
			p = &items.Plain{}
		}
		e = &entry{key: key{vault: v, item: logs.ID(t.Item)}, rev: rev, plain: p}
	}
	if s.opened != nil {
		s.opened[t.Blob] = e
	}
	return e
}

// rebuild replaces the index with the items of vaults and drops the health findings of the old index.
func (s *session) rebuild(vaults []*vaultInfo) {
	s.keepLost(vaults)
	idx := map[key]*entry{}
	for _, v := range vaults {
		for _, e := range s.read(v.id) {
			if isRecord(e.plain) {
				continue
			}
			idx[e.key] = e
		}
	}
	s.vaults, s.entries, s.breach = vaults, idx, nil
	// Only now: a refresh that breaks off keeps the old index, in which a stopped vault must stay one (04 HD-11).
	maps.DeleteFunc(s.stopped, func(v logs.ID, _ sync.Contradiction) bool { return !known(vaults, v) })
	s.report, s.findings = nil, nil
	s.gen++
}

// isRecord reports whether an item is a directory record of the CLI.
func isRecord(p *items.Plain) bool {
	return slices.ContainsFunc(p.Tags, func(t string) bool { return strings.HasPrefix(t, recordPrefix) })
}

func hasTag(p *items.Plain, tag string) bool { return slices.Contains(p.Tags, tag) }

type dirRef struct {
	name string
	id   logs.ID
}

// directory returns the secrets vaults recorded in the personal vault.
func directory(personal []*entry) []dirRef {
	var out []dirRef
	for _, e := range personal {
		if !hasTag(e.plain, dirTag) {
			continue
		}
		for _, f := range e.plain.Fields {
			if f.Label != dirLabel {
				continue
			}
			b, err := hex.DecodeString(f.Value)
			if err != nil {
				continue
			}
			if len(b) != logs.IDSize {
				continue
			}
			out = append(out, dirRef{name: e.plain.Title, id: logs.ID(b)})
		}
	}
	return out
}

// vaultOf returns the vault of an indexed entry; rebuild indexes only items of known vaults.
func (s *session) vaultOf(e *entry) *vaultInfo {
	v, ok := s.vault(e.vault)
	if !ok {
		panic("vaultapp: internal error: an indexed item of an unknown vault")
	}
	return v
}

// vault returns the vault info of an id.
func (s *session) vault(id logs.ID) (*vaultInfo, bool) {
	for _, v := range s.vaults {
		if v.id == id {
			return v, true
		}
	}
	return nil, false
}

// favoritesAD is the associated data of the favourites file (07 KS-8, CS-2).
func (s *session) favoritesAD() []byte {
	ad, _ := cbor.Marshal(struct {
		Holder  logs.ID `cbor:"holder"`
		File    string  `cbor:"file"`
		Counter uint64  `cbor:"counter"`
	}{s.rec.Authority, fileFavorites, 0})
	return ad
}

// loadFavorites reads the favourites; a missing file is an empty set.
func (s *session) loadFavorites() error {
	raw, err := s.app.files().Load(fileFavorites)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	pt, err := crypto.CAEADOpen(s.sk, "client-state", s.favoritesAD(), raw)
	if err != nil {
		return sync.ErrState
	}
	var list [][2]logs.ID
	if err := cbor.Unmarshal(pt, &list); err != nil {
		return sync.ErrState
	}
	if len(list) > maxFavorites {
		return sync.ErrState
	}
	for _, k := range list {
		s.favorites[key{vault: k[0], item: k[1]}] = true
	}
	return nil
}

// saveFavorites writes the favourites, sorted.
func (s *session) saveFavorites() error {
	list := make([][2]logs.ID, 0, len(s.favorites))
	for k := range s.favorites {
		list = append(list, [2]logs.ID{k.vault, k.item})
	}
	slices.SortFunc(list, func(a, b [2]logs.ID) int {
		if c := slices.Compare(a[0][:], b[0][:]); c != 0 {
			return c
		}
		return slices.Compare(a[1][:], b[1][:])
	})
	b, _ := cbor.Marshal(list) // fixed types always encode
	ct, _ := crypto.CAEADSeal(s.sk, "client-state", s.favoritesAD(), b)
	return s.app.files().Save(fileFavorites, ct)
}

// healthReport returns the health findings of the index without network (spec/10) for the badges and the security
// report, computed on first use after a rebuild (OI-85); the breach check runs on the security report (settings.go).
func (s *session) healthReport() *health.Report {
	if s.report != nil {
		return s.report
	}
	in := make([]health.Input, 0, len(s.entries))
	for _, e := range s.sorted() {
		in = append(in, health.Input{Vault: items.ID(e.vault), Item: items.ID(e.item), Plain: e.plain})
	}
	opt := health.Options{Now: s.app.now()}
	opt.Sites, _ = health.Embedded() // a list that fails its pin gives no hints (HE-31)
	s.report = health.Check(context.Background(), in, opt)
	s.findings = map[key]*health.Finding{}
	for i := range s.report.Findings {
		f := &s.report.Findings[i]
		s.findings[key{vault: logs.ID(f.Vault), item: logs.ID(f.Item)}] = f
	}
	return s.report
}

// sorted returns the index sorted by title (case-insensitive), then vault and item id.
func (s *session) sorted() []*entry {
	out := make([]*entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b *entry) int {
		if c := strings.Compare(strings.ToLower(title(a)), strings.ToLower(title(b))); c != 0 {
			return c
		}
		if c := slices.Compare(a.vault[:], b.vault[:]); c != 0 {
			return c
		}
		return slices.Compare(a.item[:], b.item[:])
	})
	return out
}

func title(e *entry) string { return e.plain.Title }
