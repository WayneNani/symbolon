package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
)

// AccountReplica is a validated copy of an account log that the engine keeps fresh. *account.Device implements it
// (its Sync also stops the device's writes on a fork, FR-4); LogReplica wraps a bare log (machines, verifiers).
type AccountReplica interface {
	Log() *logs.AccountLog
	Sync(served []*logs.Entry) error
}

// LogReplica is an AccountReplica over a bare account log.
type LogReplica struct{ l *logs.AccountLog }

// NewLogReplica returns an empty replica of the account log of account.
func NewLogReplica(account ID) *LogReplica { return &LogReplica{l: logs.NewAccountLog(account)} }

// Log implements AccountReplica.
func (r *LogReplica) Log() *logs.AccountLog { return r.l }

// Sync implements AccountReplica.
func (r *LogReplica) Sync(served []*logs.Entry) error { return r.l.Sync(served) }

// Config configures an Engine.
type Config struct {
	Transport Transport
	Ahead     AheadTransport // the same server, for the requests that go together (Ahead, together); nil: each alone
	Store     Store
	StateKey  crypto.Secret  // K_state (07 §3)
	Account   AccountReplica // the own account log
	Holder    ID             // the device authority (or machine) id
	Server    string         // server URL, also for the origin of the tree (20 CP-1); a stored state for another one is refused
	Joined    string         // how the holder joined (07 §2), used for a new state
	Status    string         // confirmation status (07 §4), used for a new state
	Now       func() uint64  // the holder's clock in seconds (informational times, gossip intervals)
	// Transparency reaches the server's transparency log (spec 20); nil switches transparency off (machines, tests
	// of other features): no view is kept and the key gate (TL-8) does nothing.
	Transparency TransparencyTransport
	// RPID is the account's RP ID for a new state (07 RI-7): what the user gave at account creation, recovery or a
	// security-key unlock; "" is rpid.Default. A stored state keeps its own; a pairing or confirmation handover sets
	// it (HO-5). It is never taken from the server.
	RPID string
	// Stored says what Open expects in Store.
	Stored StoredState
	// ConfirmBroken asks the user whether own entries may name the end of a head chain that does not validate (04
	// HD-12): b names the vault, the end and what is wrong. Every operation that names an end asks (Revoke, RotateVault,
	// CompleteVaultRotation, ExpireGrants, ResolveLogFork), once for each end it meets; a release and AppendVault, whose
	// entries are signed already, never do. The operation waits for the answer, so the function must not use the engine;
	// for an operation that the user did not start it returns false. On false the operation fails with ErrDeclined and
	// ErrBrokenHeads; nil never asks, and it fails with ErrBrokenHeads.
	ConfirmBroken func(b *BrokenHeadsError) bool
}

// StoredState says what Open expects in the holder's store (07 CS-23).
type StoredState int

// Values of Config.Stored.
const (
	// StoredAny loads the stored state or starts a new one: for holders that cannot tell a first start from a loss.
	StoredAny StoredState = iota
	// StoredRequired is for a holder that has stored a state before: a missing one is ErrStateMissing.
	StoredRequired
	// StoredNew is for a holder that is being set up, or whose user gave up a lost state: it starts a new state and
	// replaces whatever an earlier, abandoned setup left in the store.
	StoredNew
)

// Engine is the client-side sync engine of one account and holder (spec 04 §3, 07): it fetches and validates the
// account log, vault logs, vault heads and blobs, the account logs of other signers and authors, keeps the
// high-water marks and heads in the persistent ClientState, and detects rollbacks, forks and withheld objects.
//
// Every public operation works on a copy of the state and persists it only if the whole operation succeeds, so a
// rejected server response leaves the persisted high-water marks unchanged. In-memory log copies may hold validated
// entries beyond the persisted marks; they are lower bounds as well. An Engine is not safe for concurrent use.
type Engine struct {
	cfg        Config
	st         *ClientState
	file       *Guarded // the stored form of st
	peers      map[ID]*LogReplica
	orgs       map[ID]*logs.OrgLog
	vaults     map[ID]*vaultReplica
	auth       *Authority
	keys       *Keyring
	call       *call
	plans      bool             // the requests are only noted, and the answers empty (together)
	dropped    []LogDrop        // own entries of abandoned account branches dropped by syncs (FR-9)
	noticed    []Notice         // of entries taken in by operations that return no notices (Notices)
	uncompared []ID             // see Uncompared
	cosigs     map[string]error // why the co-signers' records of the last scan do not count (WitnessStatus.Problem)
}

// vaultReplica is the in-memory view of one vault: its validated log, the accepted head state and the blobs of the
// accepted triples.
type vaultReplica struct {
	log      *logs.VaultLog
	state    *items.VaultState
	blobs    items.BlobMap
	accepted []*HeadRecord // the head records that the last sync accepted (headStored)
}

// call is the context of one public operation: the working copy of the state and the peers fetched so far.
type call struct {
	ctx     context.Context
	w       *ClientState
	fetched map[ID]bool
	orgs    map[ID]bool // org logs synced in this operation
	adopted bool        // the account replica adopted a rotation (adopt)
	drops   []LogDrop   // own abandoned entries dropped in this operation (FR-9)
	scanned bool        // the transparency view was brought up to date (key gate, TL-8)
}

func newCall(ctx context.Context, w *ClientState) *call {
	return &call{ctx: ctx, w: w, fetched: map[ID]bool{}, orgs: map[ID]bool{}}
}

// Notice is an account-log change that clients show on every device (AL-11, G9): the entry's seq and type and the
// authorities that signed it.
type Notice struct {
	Seq     uint64
	Type    string
	Signers []ID
}

// notifyTypes are the account-log entry types of AL-11.
var notifyTypes = map[string]bool{
	logs.TypeAddAuthority: true, logs.TypeRemoveAuthority: true, logs.TypeRotate: true,
	logs.TypeAddCredential: true, logs.TypeSetMinVersion: true, logs.TypeResolveFork: true,
}

// Open loads the holder's state from cfg.Store, or starts a new state if none is stored. A stored state must open
// under cfg.StateKey, belong to cfg.Holder, cfg.Server and the replica's account (ErrState) and must not demand a
// newer format version than this client supports (logs.ErrUnsupportedVersion, CS-1). An invalid cfg.RPID is
// ErrInvalid. cfg.Stored decides about a missing state (CS-23). Open does not contact the server.
func Open(cfg Config) (*Engine, error) {
	if cfg.RPID != "" {
		if err := rpid.Check(cfg.RPID); err != nil {
			return nil, ErrInvalid
		}
	}
	e := &Engine{cfg: cfg, peers: map[ID]*LogReplica{}, orgs: map[ID]*logs.OrgLog{}, vaults: map[ID]*vaultReplica{},
		keys: NewKeyring(), file: NewGuarded(cfg.Store, StateFile)}
	e.auth = NewAuthority(resolver{e})
	raw, err := e.file.Load()
	if errors.Is(err, ErrNotFound) {
		if cfg.Stored == StoredRequired {
			return nil, ErrStateMissing
		}
		e.st = e.newState()
		return e, nil
	}
	if err != nil {
		return nil, err
	}
	if cfg.Stored == StoredNew {
		e.st = e.newState()
		return e, nil
	}
	st, err := OpenState(cfg.StateKey, cfg.Holder, raw)
	if err != nil {
		return nil, err
	}
	if st.Server != cfg.Server {
		return nil, ErrState
	}
	if st.Account.Account != cfg.Account.Log().Account() {
		return nil, ErrState
	}
	if st.MinVersion > logs.Version {
		return nil, logs.ErrUnsupportedVersion
	}
	for i := range st.Heads {
		vs, _ := st.Heads[i].Restore() // checked by OpenState
		e.vaults[st.Heads[i].Vault] = e.newVault(st.Heads[i].Vault, vs)
	}
	e.st = st
	return e, nil
}

// CheckStored reports whether the stored state is still the one this engine holds (07 CS-4a): ErrStateChanged if
// another process changed it since; the caller then opens the state again. A caller that gave up the lock of the data
// directory for a while asks after it took the lock again. A stored state that differs in nothing but its write
// counter (a sync of another process that found nothing new) is no change: the engine goes on from it.
func (e *Engine) CheckStored() error {
	raw, changed := e.file.compare()
	if !errors.Is(changed, ErrStateChanged) {
		return changed
	}
	if raw == nil { // it vanished
		return changed
	}
	st, err := OpenState(e.cfg.StateKey, e.cfg.Holder, raw)
	if err != nil {
		return err
	}
	same := *e.st
	same.Counter = st.Counter
	if !bytes.Equal(must(cbor.Marshal(&same)), must(cbor.Marshal(st))) {
		return changed
	}
	e.st = st
	e.file.adopt(raw)
	return nil
}

// Persist writes the state as it is: the first state of a new holder, before anything records that the holder exists
// (07 CS-23).
func (e *Engine) Persist() error {
	return e.write(e.st.clone())
}

// newState returns the state of a holder that has not stored one yet.
func (e *Engine) newState() *ClientState {
	l := e.cfg.Account.Log()
	return &ClientState{V: stateVersion, Holder: e.cfg.Holder, Account: l.Ref(), Server: e.cfg.Server,
		RPID: storedRPID(e.cfg.RPID), Joined: e.cfg.Joined, Status: e.cfg.Status, MinVersion: logs.BaseVersion, Logs: Logs{Orgs: []LogHWM{}, Vaults: []LogHWM{}},
		Heads: []HeadState{}, Peers: []Pin{}, Orgs: []OrgPin{}, Machines: []MachinePin{}, Gossip: []GossipSeen{}}
}

func (e *Engine) newVault(id ID, vs *items.VaultState) *vaultReplica {
	return &vaultReplica{log: logs.NewVaultLog(id, resolver{e}), state: vs, blobs: items.BlobMap{}}
}

// vault returns the replica of a vault, creating an empty one.
func (e *Engine) vault(id ID) *vaultReplica {
	v, ok := e.vaults[id]
	if !ok {
		v = e.newVault(id, items.NewVaultState(items.ID(id)))
		e.vaults[id] = v
	}
	return v
}

func (e *Engine) now() uint64 { return e.cfg.Now() }

// RPID returns the account's pinned RP ID (07 RI-2): the stored one, rpid.Default if none is stored.
func (e *Engine) RPID() string {
	if e.st.RPID == "" {
		return rpid.Default
	}
	return e.st.RPID
}

// State returns a copy of the persisted client state.
func (e *Engine) State() *ClientState { return e.st.clone() }

// Keys returns the engine's keyring (items.KeySource for the vaults it syncs).
func (e *Engine) Keys() *Keyring { return e.keys }

// Authority returns the engine's write authority (items.WriteAuthority over its validated logs).
func (e *Engine) Authority() *Authority { return e.auth }

// Reader returns an items.Reader over the engine's logs and keyring.
func (e *Engine) Reader() *items.Reader { return &items.Reader{Authority: e.auth, Keys: e.keys} }

// VaultLog returns the validated copy of a vault log (empty before the first SyncVault).
func (e *Engine) VaultLog(vault ID) *logs.VaultLog { return e.vault(vault).log }

// VaultState returns the accepted head state of a vault.
func (e *Engine) VaultState(vault ID) *items.VaultState { return e.vault(vault).state }

// Author returns the own account and its current account-log position, the author of new revisions and heads.
func (e *Engine) Author() items.Author {
	l := e.cfg.Account.Log()
	return items.Author{Account: items.ID(l.Account()), Ref: toItemsRef(l.Head())}
}

// AddTK stores a vault key after checking it against the validated vault log (Keyring.Add).
func (e *Engine) AddTK(vault ID, epoch uint64, tk crypto.Secret) error {
	return e.keys.Add(e.vault(vault).log, epoch, tk)
}

// Open opens the accepted revision of an item from the blobs of the last sync (IT-1…IT-6). An unknown item is
// ErrNotFound; a blob that is not held is ErrMissing.
func (e *Engine) Open(vault, item ID) (*items.Revision, error) {
	t, ok := e.vault(vault).state.Lookup(items.ID(item))
	if !ok {
		return nil, ErrNotFound
	}
	o := e.OpenAll(vault, []items.Triple{t})[0]
	return o.Rev, o.Err
}

// OpenAll is Open for the accepted triples ts of a vault, in their order, on all cores.
func (e *Engine) OpenAll(vault ID, ts []items.Triple) []items.Opened {
	held := e.vault(vault).blobs
	blobs := make([][]byte, len(ts))
	for i, t := range ts {
		blobs[i] = held[t.Blob]
	}
	out := e.Reader().OpenAccepted(items.ID(vault), ts, blobs)
	for i, b := range blobs {
		if b == nil {
			out[i].Err = ErrMissing
		}
	}
	return out
}

// SetStatus records the holder's confirmation status (07 §4) and persists it.
func (e *Engine) SetStatus(status string) error {
	if !oneOf(status, StatusConfirmed, StatusUnconfirmed) {
		return ErrInvalid
	}
	return e.run(context.Background(), func(w *ClientState) error {
		w.Status = status
		return nil
	})
}

// run executes one public operation on a working copy of the state and persists the copy if fn succeeds. What an
// operation must keep although it fails goes through persist.
func (e *Engine) run(ctx context.Context, fn func(w *ClientState) error) error {
	w := e.st.clone()
	e.call = newCall(ctx, w)
	defer func() { e.call = nil }()
	if err := fn(w); err != nil {
		e.persistAlarm(err)
		return surface(err)
	}
	keepCopies(w)
	if err := e.replace(w); err != nil {
		return err
	}
	e.dropped = append(e.dropped, e.call.drops...)
	return nil
}

// persist changes the persisted state at once, in one state write (CS-4), whatever becomes of the operation in progress:
// run drops everything else of an operation that fails. On an error the state stays as it was, also in memory. The
// working copy of the operation does not get the change, and it replaces the persisted state when the operation succeeds:
// what must outlast that as well, the operation changes in its working copy too.
func (e *Engine) persist(change func(st *ClientState)) error {
	st := e.st.clone()
	change(st)
	return e.replace(st)
}

// replace stores st as the next state (CS-4: the write counter increases by one per write). One equal to the stored state is
// not written again; the stored file is still checked (CS-4a).
func (e *Engine) replace(st *ClientState) error {
	st.Counter = e.st.Counter
	if e.file.present && bytes.Equal(st.Encode(), e.st.Encode()) {
		return e.file.Check()
	}
	return e.write(st)
}

func (e *Engine) write(st *ClientState) error {
	st.Counter = e.st.Counter + 1
	if err := e.save(st); err != nil {
		return err
	}
	e.st = st
	return nil
}

// clone returns a copy of the state whose lists can be modified independently; TestCloneIndependent names what is
// shared and why.
func (s *ClientState) clone() *ClientState {
	c := *s
	c.Logs.Orgs = slices.Clone(s.Logs.Orgs)
	c.Logs.Vaults = slices.Clone(s.Logs.Vaults)
	c.Heads = slices.Clone(s.Heads)
	c.Peers = slices.Clone(s.Peers)
	c.Orgs = slices.Clone(s.Orgs)
	c.Machines = slices.Clone(s.Machines)
	c.Gossip = slices.Clone(s.Gossip)
	c.Switches = slices.Clone(s.Switches)
	c.Outbox = slices.Clone(s.Outbox)
	c.Written = slices.Clone(s.Written)
	c.Emergency = slices.Clone(s.Emergency)
	c.BreakGlass = slices.Clone(s.BreakGlass)
	c.Revocations = slices.Clone(s.Revocations)
	c.AccountLog = slices.Clone(s.AccountLog)
	c.Copies = slices.Clone(s.Copies)
	c.Tlog = s.Tlog.clone()
	c.IdP = slices.Clone(s.IdP)
	c.Agents = slices.Clone(s.Agents)
	return &c
}

// Sync syncs the account log, then every known vault: the personal vault and every vault with a high-water mark
// (SY-4 order within each vault), except those of an owner the user did not accept (05 SH-11). It returns the
// account-log notices.
func (e *Engine) Sync(ctx context.Context) ([]Notice, error) {
	var notices []Notice
	err := e.run(ctx, func(w *ClientState) error {
		n, err := e.syncAccount(ctx, w)
		if err != nil {
			return err
		}
		notices = n
		pv, _ := e.cfg.Account.Log().PersonalVault()
		if err := e.reloadKeyring(ctx, w, pv); err != nil {
			return err
		}
		ids := []ID{pv}
		for _, h := range w.Logs.Vaults {
			ids = append(ids, h.ID)
		}
		for _, id := range ids {
			if _, err := e.syncVault(ctx, w, id); errors.Is(err, ErrNotAccepted) {
				continue // a mark of a vault that only another device uses (SH-11)
			} else if err != nil {
				return err
			}
		}
		return nil
	})
	return notices, err
}

// reloadKeyring loads the personal vault's keys again after the account replica adopted a rotation in this
// operation: the new epoch's TK is wrapped under the new AK (TK-2).
func (e *Engine) reloadKeyring(ctx context.Context, w *ClientState, pv ID) error {
	if !e.call.adopted {
		return nil
	}
	_, err := e.loadKeyring(ctx, w, e.cfg.Account.(*account.Device), pv)
	return err
}

// Fork is what a client shows the user before a fork resolution is accepted (FR-4, 05 §5 step 1): the first
// differing seq and both entries there, with the authorities that signed them.
type Fork struct {
	Seq           uint64
	Own, Served   *logs.Entry
	OwnSigners    []ID // authorities of the own copy that signed Own
	ServedSigners []ID // authorities of the own copy that signed Served (the served branch replayed before)
	// Keep is the served branch from genesis, validated.
	Keep []*logs.Entry
}

// Same reports whether f is the fork o with the same end of the served branch: what the user saw as o.
func (f Fork) Same(o Fork) bool {
	return f.Own.Hash() == o.Own.Hash() && f.Keep[len(f.Keep)-1].Hash() == o.Keep[len(o.Keep)-1].Hash()
}

// AcceptResolution lets the user of this device move its account log to the branch the server serves when that
// branch resolves a fork (FR-5, 05 §5). It fetches the account log from genesis, finds the first seq at which it
// differs from the device's acknowledged copy (ErrInvalid if it does not), validates the served branch from
// genesis (LV, AL; its replay error otherwise, before the user is asked), asks confirm with both entries
// (ErrDeclined on no) and switches the device (account.Device.AcceptResolution: a resolve-fork that abandons
// exactly the own entry, signed by a recovery authority active in the own copy, no entry before it by an authority
// removed in the own copy, removals of authorities active in the own copy signed by one; otherwise logs.ErrFork).
// The persisted high-water mark must be held by the device's copy before the switch; the switch is recorded in
// the client state (Switch) and the mark moves to the accepted branch. Afterwards a rotation of the accepted
// branch is adopted like after any account sync.
func (e *Engine) AcceptResolution(ctx context.Context, d *account.Device, confirm func(Fork) bool) error {
	return e.run(ctx, func(w *ClientState) error {
		served, err := e.fetchLog(ctx, accountLog(d.Log().Account()), 0)
		if err != nil {
			return err
		}
		own, _ := logs.ReplayAccount(d.Log().Account(), d.Log().Entries()[:acknowledged(d)]) // validated before
		if err := contains(own, w.Logs.Account); err != nil {
			return err
		}
		f, forked := own.ForkPoint(served)
		if !forked {
			return ErrInvalid
		}
		// The user decides on what is shown (FR-4): the served branch must replay before its entry and signers are
		// shown, so that a server cannot present an entry with signers it made up.
		if _, err := logs.ReplayAccount(d.Log().Account(), served); err != nil {
			return classify(err)
		}
		mine, _ := own.Entry(f)
		if !confirm(Fork{Seq: f, Own: mine, Served: served[f], OwnSigners: signers(own, mine),
			ServedSigners: signers(own, served[f]), Keep: served}) {
			return ErrDeclined
		}
		res, err := d.AcceptResolution(served)
		if err != nil {
			return classify(err)
		}
		e.dropAbandonedHeads(w, e.ownAccount(), res.Abandoned.Seq) // FR-10; vault and org logs follow at their next sync (FR-9)
		w.Written = nil                                            // signed on the abandoned branch (07 CS-13b)
		w.Switches = append(w.Switches, Switch{Abandoned: res.Abandoned, Resolve: res.Resolve, At: e.now()})
		w.Logs.Account = LogRef{}
		_, err = e.syncAccount(ctx, w)
		return err
	})
}

// SyncAccount fetches and validates the own account log (FR-1, FR-2, FR-5) and returns the notices of new entries
// (AL-11).
func (e *Engine) SyncAccount(ctx context.Context) ([]Notice, error) {
	var notices []Notice
	err := e.run(ctx, func(w *ClientState) error {
		n, err := e.syncAccount(ctx, w)
		notices = n
		return err
	})
	return notices, err
}

func (e *Engine) syncAccount(ctx context.Context, w *ClientState) ([]Notice, error) {
	r := e.cfg.Account
	old := r.Log().Entries() // a sync only extends the copy (it never switches branches, FR-4)
	served, err := e.fetchLog(ctx, accountLog(r.Log().Account()), from(acknowledged(r)))
	if err != nil {
		return nil, err
	}
	if err := advance(r, served, w.Logs.Account); err != nil {
		return nil, err
	}
	if err := e.adopt(ctx); err != nil {
		return nil, err
	}
	l := r.Log()
	w.Logs.Account = ackHead(r)
	w.AccountLog = accountCopy(r) // together with the mark (07 CS-13)
	w.Account = l.Ref()
	w.MinVersion = max(w.MinVersion, l.MinVersion())
	return notices(l, uint64(len(old))), nil
}

// adopt installs the AK of a rotation another device appended (05 §6 step 7, OI-31) when the replica is an
// account.Device that no longer holds the AK of the log's current epoch: it fetches the envelopes addressed to the
// device's kid, opens the one of the newest entry that delivers an AK to it (Device.AdoptRotation: AK-2, AK-3, each
// envelope is tried, the server's log position is not trusted) and loads the identity of the new epoch (ID-K1).
// Errors of AdoptRotation are returned as they are: logs.ErrEnvelope for a withheld or forged envelope,
// account.ErrState for a device the log no longer lists, account.ErrAKOutdated when the newest delivery is older
// than the current epoch.
func (e *Engine) adopt(ctx context.Context) error {
	d, isDevice := e.cfg.Account.(*account.Device)
	if !isDevice {
		return nil
	}
	if d.AKCurrent() {
		return nil
	}
	kid := d.Kid()
	envs, err := e.cfg.Transport.GetEnvelopes(ctx, kid[:], 0)
	if err != nil {
		return err
	}
	dl, _ := d.Log().LatestAKDelivery(kid) // no delivery: AdoptRotation reports account.ErrState
	key := account.EnvelopeKey{Entry: dl.Entry.Hash, Recipient: kid}
	_, err = d.AdoptRotation(nil)
	for _, env := range envs {
		if _, err = d.AdoptRotation(account.Envelopes{key: env.Payload}); err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	e.call.adopted = true
	return e.LoadIdentity(ctx, d)
}

// pendingReplica is implemented by replicas that hold entries the server has not acknowledged yet
// (account.Device, 05 §18).
type pendingReplica interface{ Pending() []*logs.Entry }

// acknowledged returns the number of leading entries of the replica's log that the server is known to hold: the
// whole log, minus the pending entries of a replica that has some. The account log is fetched from there (OI-32):
// fetching from the end of a copy whose last entries are still pending would return nothing from a server that
// holds only the acknowledged prefix, which RB-2 cannot tell apart from a lost race.
func acknowledged(r AccountReplica) uint64 {
	n := r.Log().Len()
	if p, ok := r.(pendingReplica); ok {
		n -= uint64(len(p.Pending()))
	}
	return n
}

// ackHead returns the position of the last acknowledged entry of the replica (zero for none). Only acknowledged
// entries become the high-water mark: a pending entry that a lost race discards never was on the server (RB-2,
// RB-3), so a mark on it would turn the next honest sync into a rollback or fork alarm.
func ackHead(r AccountReplica) LogRef {
	n := acknowledged(r)
	if n == 0 {
		return LogRef{}
	}
	en, _ := r.Log().Entry(n - 1)
	return en.Ref()
}

// advance validates served against the replica r and the high-water mark hwm (FR-2): a log that ends below the
// mark is a rollback, a different entry at or before the mark a fork. Replicas never switch branches here (FR-4: a
// fork is a hard stop until the user resolves it, AcceptResolution). If r does not hold the mark's position yet
// (a fresh copy after a restart), served is first validated in a scratch copy, so that a fork or rollback cannot
// poison the replica.
func advance(r AccountReplica, served []*logs.Entry, hwm LogRef) error {
	if short(r.Log().Len(), hwm) {
		if err := checkAccount(r.Log().Clone(), served, hwm); err != nil {
			return err
		}
	}
	if err := r.Sync(served); err != nil {
		return classify(err)
	}
	return contains(r.Log(), hwm)
}

func checkAccount(l *logs.AccountLog, served []*logs.Entry, hwm LogRef) error {
	if err := l.Sync(served); err != nil {
		return classify(err)
	}
	return contains(l, hwm)
}

// short reports whether a copy of n entries does not hold the position of a set high-water mark.
func short(n uint64, hwm LogRef) bool {
	if isZero(hwm) {
		return false
	}
	return n <= hwm.Seq
}

// isZero reports whether a high-water mark is unset.
func isZero(r LogRef) bool { return r.Hash == Hash{} }

// container is a validated log copy that can check positions.
type container interface {
	Contains(LogRef) error
	Head() LogRef
}

// contains checks that a set position is in the copy (ErrRollback beyond it, ErrFork on another hash).
func contains(c container, ref LogRef) error {
	if isZero(ref) {
		return nil
	}
	return classify(c.Contains(ref))
}

// from returns the seq to fetch from for a copy of n entries: its last entry (so that the server's copy of it is
// compared, FR-2), or 0.
func from(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	return n - 1
}

// notices returns the AL-11 notices of the entries of l from seq start on.
func notices(l *logs.AccountLog, start uint64) []Notice {
	var out []Notice
	for s := start; s < l.Len(); s++ {
		en, _ := l.Entry(s)
		if !notifyTypes[en.Type] {
			continue
		}
		out = append(out, Notice{Seq: s, Type: en.Type, Signers: signers(l, en)})
	}
	return out
}

// signers returns the authorities whose kids signed an entry (active in the state before it).
func signers(l *logs.AccountLog, en *logs.Entry) []ID {
	var out []ID
	for _, s := range en.Sigs {
		if a, ok := l.ActiveAt(s.Kid, "", en.Seq-1); ok {
			out = append(out, a.ID)
		}
	}
	return out
}

func accountLog(id ID) logs.LogID { return logs.LogID{Kind: logs.KindAccount, ID: id} }

func vaultLog(id ID) logs.LogID { return logs.LogID{Kind: logs.KindVault, ID: id} }

// fetchLog fetches and decodes the entries of a log from seq on (LV-1 format checks).
func (e *Engine) fetchLog(ctx context.Context, id logs.LogID, seq uint64) ([]*logs.Entry, error) {
	raw, err := e.cfg.Transport.GetLog(ctx, id, seq)
	if err != nil {
		return nil, err
	}
	return logs.DecodeEntries(raw)
}

// resolver gives vault-log replay and the write authority access to account logs (logs.Resolver): the own replica,
// and the logs of other accounts, fetched once per operation and checked against their pins (PN-1, PN-3).
type resolver struct{ e *Engine }

// Account implements logs.Resolver.
func (r resolver) Account(id ID) (*logs.AccountLog, error) {
	own := r.e.cfg.Account.Log()
	if id == own.Account() {
		return own, nil
	}
	return r.e.peer(id)
}

// Org implements logs.Resolver: the validated copy of a pinned org log (PN-4), synced once per operation.
func (r resolver) Org(ref logs.OrgRef) (*logs.OrgLog, error) { return r.e.org(ref) }

// peer returns the validated copy of another account's log. Inside an operation it is fetched (once) and advanced
// first; outside, the copy of the last operation is used.
func (e *Engine) peer(id ID) (*logs.AccountLog, error) {
	c := e.call
	if c == nil {
		return e.known(id)
	}
	if c.fetched[id] {
		return e.known(id)
	}
	c.fetched[id] = true
	return e.fetchPeer(c, id)
}

func (e *Engine) known(id ID) (*logs.AccountLog, error) {
	p, ok := e.peers[id]
	if !ok {
		return nil, ErrNotFound
	}
	return p.Log(), nil
}

func pinKey(p Pin) []byte { return p.Account.Account[:] }

// fetchPeer fetches another account's log, validates it against the pin's seen position (rollback, fork) and genesis
// kid (crypto.ErrKeyChanged, PN-3), and records a new account as seen (PN-1: the genesis is kept for key-change
// detection; only Contact, a grant or an org invitation make it an accepted pin). The pin's position and the copy of
// the log's last entries (07 CS-16) move together; a fork stops the pin until its user moves it (03 FR-12,
// AcceptPeerResolution).
func (e *Engine) fetchPeer(c *call, id ID) (*logs.AccountLog, error) {
	p, ok := e.peers[id]
	if !ok {
		p = NewLogReplica(id)
	}
	raw, err := e.cfg.Transport.GetLog(c.ctx, accountLog(id), from(p.Log().Len()))
	if err != nil {
		return nil, &peerLogError{account: id, err: err}
	}
	served, err := logs.DecodeEntries(raw)
	if err != nil {
		return nil, err
	}
	pin, pinned := lookup(c.w.Peers, id[:], pinKey)
	if err := checkGenesis(id, served, pin, pinned); err != nil {
		return nil, peerStop{err}
	}
	if err := advance(p, served, pin.Seen); err != nil {
		return nil, peerStop{err}
	}
	l := p.Log()
	if !pinned {
		pin = Pin{Account: l.Ref(), State: PinSeen, Since: e.now()}
	}
	// A pinned genesis was compared when it was served (checkGenesis); a copy only grows from it.
	pin.Seen = l.Head()
	c.w.Peers = upsert(c.w.Peers, pin, pinKey)
	setCopy(c.w, accountLog(id), l.Entries()) // the pinned branch A of a later fork (07 CS-16, 03 FR-12)
	e.peers[id] = p
	return l, nil
}

// checkGenesis compares a served genesis entry of a pinned account with the pin before the log is compared with the
// copy: another genesis kid is a key change (PN-3, crypto.ErrKeyChanged), not only a fork. A genesis that does not
// validate is left to the replay.
func checkGenesis(id ID, served []*logs.Entry, pin Pin, pinned bool) error {
	if !pinned {
		return nil
	}
	if len(served) == 0 {
		return nil
	}
	l, err := logs.ReplayAccount(id, served[:1])
	if err != nil {
		return nil
	}
	return crypto.CheckPin(pin.Account.Genesis, l.GenesisKid())
}

// lookup finds the element with key k in a list sorted by key.
func lookup[T any](list []T, k []byte, key func(T) []byte) (T, bool) {
	i, found := slices.BinarySearchFunc(list, k, func(e T, k []byte) int { return bytes.Compare(key(e), k) })
	if !found {
		var zero T
		return zero, false
	}
	return list[i], true
}

// upsert inserts or replaces v in a list sorted by key. The list must be owned by the caller.
func upsert[T any](list []T, v T, key func(T) []byte) []T {
	i, found := slices.BinarySearchFunc(list, key(v), func(e T, k []byte) int { return bytes.Compare(key(e), k) })
	if found {
		list[i] = v
		return list
	}
	return slices.Insert(list, i, v)
}

// errNoHead reports a server that serves no head at the client's last accepted position.
var errNoHead = fmt.Errorf("%w: no head at the accepted position", ErrRollback)
