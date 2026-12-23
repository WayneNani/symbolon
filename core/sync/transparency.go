package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log of account logs (spec/20, TL-3…TL-10). The engine keeps a view of the server's tree in the client
// state (ClientState.Tlog), extends it from the leaves on every SyncTransparency, compares it with the account logs
// it validated (own and pinned), with the co-signatures of the configured witnesses, with the heads of the own
// devices' gossip and with a handed-over floor, and gates key material sent to other accounts on it (TL-8). An
// alarm is written to the client state even though the operation that found it fails (TL-7) and stays until the
// user acknowledges it (AcceptTransparency).

// TransparencyTransport reaches the transparency log of the server (TL-12, TL-13). *client.Session and the harness
// implement it. Nothing it returns is trusted.
type TransparencyTransport interface {
	// GetTreeHead returns the size and root of the server's tree and the co-signatures it relays.
	GetTreeHead(ctx context.Context) (tlog.Served, error)
	// GetTreeLeaves returns the encoded leaves with start ≤ index < end (at most tlog.LeavesPage).
	GetTreeLeaves(ctx context.Context, start, end uint64) ([][]byte, error)
	// GetConsistencyProof returns the consistency proof from size from to size to.
	GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error)
}

// Transparency errors (spec 20).
const (
	// ErrTransparency: an alarm of the transparency log is set or was found (TL-7): the server showed a tree or a log
	// that contradicts what this holder saw before. Key material is not sent to other accounts until the user
	// acknowledges it.
	ErrTransparency Error = "sync: transparency alarm"
	// ErrUnlogged: another account's log holds entries the transparency log does not (TL-8b).
	ErrUnlogged = tlog.ErrUnlogged
	// ErrUnwitnessed: another account's newest entry is not covered by enough witnesses yet (TL-8c).
	ErrUnwitnessed = tlog.ErrUnwitnessed
)

// Alarm kinds (TL-7).
const (
	AlarmRollback = "rollback" // the tree, or a log the tree holds, is shorter than seen before
	AlarmSplit    = "split"    // a head that is not an extension of the view
	AlarmConflict = "conflict" // two leaves at one position of a monitored account
	AlarmUnlogged = "unlogged" // validated entries the tree does not hold
	AlarmMismatch = "mismatch" // validated entries that differ from the logged ones
)

// Transparency limits (spec 20 §5.5, TL-9).
const (
	// StaleAfter is the age after which a witness's newest co-signature, or an unwitnessed own leaf, is reported
	// (TL-9), and the age of a co-signature that still counts as fresh for a recovery (TL-10), in seconds.
	StaleAfter = 24 * 3600
	// ScanInterval is how often a routine refresh scans the tree (TL-3b), in seconds; an alarm is reported on
	// every refresh until it is acknowledged.
	ScanInterval = 3600
)

// TlogState is the transparency part of the client state (07 §2 tlog).
type TlogState struct {
	View      tlog.View     `cbor:"view"`
	Witnesses []WitnessSeen `cbor:"witnesses"` // the configured witnesses, sorted by kid
	Threshold uint64        `cbor:"threshold"` // k (0: no witness required)
	Witnessed uint64        `cbor:"witnessed"` // the size covered by k co-signatures (TL-5)
	Baseline  uint64        `cbor:"baseline"`  // conflicts below this leaf index are acknowledged (TL-7)
	Floor     *TreeRef      `cbor:"floor,omitempty"`
	Alarm     *Alarm        `cbor:"alarm,omitempty"`
	Pending   uint64        `cbor:"pending,omitempty"` // since when the own newest leaf is unwitnessed (TL-9)
	Scanned   uint64        `cbor:"scanned,omitempty"` // the time of the last scan that was due (TL-3b)
}

// WitnessSeen is a configured witness and its newest co-signature this holder verified: the co-signed size and
// root, the witness's time and this holder's time of the verification (0: none yet).
type WitnessSeen struct {
	Kid  crypto.Kid `cbor:"kid"`
	Size uint64     `cbor:"size"`
	Root tlog.Hash  `cbor:"root"`
	Time uint64     `cbor:"time"`
	Seen uint64     `cbor:"seen"`
}

// TreeRef is a tree head without its origin: a size and a root.
type TreeRef struct {
	Size uint64    `cbor:"size"`
	Root tlog.Hash `cbor:"root"`
}

// Alarm is a transparency alarm (TL-7): its kind, this holder's time, the view's size, the other size involved and
// the tag of the account it concerns (nil for an alarm about the tree: a rollback or split of it, or a state written
// before alarms named the account).
type Alarm struct {
	Kind  string     `cbor:"kind"`
	At    uint64     `cbor:"at"`
	Size  uint64     `cbor:"size"`
	Other uint64     `cbor:"other"`
	Tag   *tlog.Hash `cbor:"tag,omitempty"`
}

// alarmKey is an alarm in comparable form.
type alarmKey struct {
	alarm  Alarm
	tag    tlog.Hash
	tagged bool
}

func (a Alarm) key() alarmKey {
	k := alarmKey{alarm: a}
	k.alarm.Tag = nil
	if a.Tag != nil {
		k.tag, k.tagged = *a.Tag, true
	}
	return k
}

// concerns reports whether the alarm concerns the account with tag.
func (a Alarm) concerns(tag tlog.Hash) bool {
	if a.Tag == nil {
		return false
	}
	return *a.Tag == tag
}

// alarmError is an alarm found by an operation: run persists it (TL-7). It matches ErrTransparency and the error of
// core/tlog that found it.
type alarmError struct {
	alarm Alarm
	err   error
}

func (a *alarmError) Error() string {
	return fmt.Sprintf("%s (%s at tree size %d, %d): %s", ErrTransparency, a.alarm.Kind, a.alarm.Size, a.alarm.Other, a.err)
}

func (a *alarmError) Unwrap() []error { return []error{ErrTransparency, a.err} }

// newTlog returns the transparency state of a holder that has none yet.
func newTlog() *TlogState {
	return &TlogState{View: tlog.NewView(), Witnesses: []WitnessSeen{}}
}

func witnessKey(w WitnessSeen) []byte { return w.Kid[:] }

// check validates a decoded transparency state (ErrState).
func (t *TlogState) check() error {
	if err := t.View.Check(); err != nil {
		return ErrState
	}
	if len(t.Witnesses) > tlog.MaxWitnesses {
		return ErrState
	}
	if !ascending(t.Witnesses, witnessKey) {
		return ErrState
	}
	if t.Threshold > uint64(len(t.Witnesses)) {
		return ErrState
	}
	if t.Witnessed > t.View.Size {
		return ErrState
	}
	return checkAlarm(t.Alarm)
}

func checkAlarm(a *Alarm) error {
	if a == nil {
		return nil
	}
	if !oneOf(a.Kind, AlarmRollback, AlarmSplit, AlarmConflict, AlarmUnlogged, AlarmMismatch) {
		return ErrState
	}
	return nil
}

// clone returns a copy whose lists can be changed independently.
func (t *TlogState) clone() *TlogState {
	if t == nil {
		return nil
	}
	c := *t // View.Extend copies what it appends to; the tags' marks and the witnesses are also changed in place
	c.View.Tags = slices.Clone(t.View.Tags)
	c.Witnesses = slices.Clone(t.Witnesses)
	return &c
}

// tlogOf returns the working copy's transparency state, creating it.
func tlogOf(w *ClientState) *TlogState {
	if w.Tlog == nil {
		w.Tlog = newTlog()
	}
	return w.Tlog
}

// TransparencyStatus is what a client shows about the transparency log (spec 20 §5).
type TransparencyStatus struct {
	On        bool             // the engine has a transparency transport
	Size      uint64           // the view's size
	Witnessed uint64           // the size covered by Threshold co-signatures
	Threshold int              // witnesses required (0: none)
	Witnesses []WitnessStatus  // the configured witnesses
	Alarm     *Alarm           // the alarm, if any (TL-7)
	Conflicts []ConflictStatus // the conflicts kept as evidence
	Baseline  uint64           // conflicts below this leaf index are acknowledged (TL-7)
	OwnStale  bool             // the own newest leaf is unwitnessed for more than StaleAfter (TL-9)
}

// ConflictStatus is a conflict kept as evidence and whether the user acknowledged it: below the baseline (TL-7) or,
// for the own account, by accepting a fork resolution (TL-7a).
type ConflictStatus struct {
	tlog.Conflict
	Acknowledged bool
}

// WitnessStatus is one configured witness: its newest verified co-signature and whether it is stale (TL-9).
type WitnessStatus struct {
	Kid   crypto.Kid
	Size  uint64
	Time  uint64
	Stale bool
}

// Transparency returns the transparency status of the persisted state.
func (e *Engine) Transparency() TransparencyStatus {
	st := TransparencyStatus{On: e.cfg.Transparency != nil}
	t := e.st.Tlog
	if t == nil {
		return st
	}
	now := e.now()
	st.Size, st.Witnessed, st.Threshold, st.Baseline = t.View.Size, t.Witnessed, int(t.Threshold), t.Baseline //nolint:gosec // G115: the threshold is bounded by the configured witnesses
	st.Alarm = t.Alarm
	for _, c := range t.View.Conflicts {
		st.Conflicts = append(st.Conflicts, ConflictStatus{Conflict: c, Acknowledged: t.View.Acknowledged(c, t.Baseline)})
	}
	for _, w := range t.Witnesses {
		st.Witnesses = append(st.Witnesses, WitnessStatus{Kid: w.Kid, Size: w.Size, Time: w.Time,
			Stale: stale(w.Seen, now) || ahead(w)})
	}
	if t.Pending != 0 {
		st.OwnStale = stale(t.Pending, now)
	}
	return st
}

// stale reports whether a time (0: never) lies StaleAfter or more before now, or was recorded while the clock ran
// ahead (elapsed).
func stale(at, now uint64) bool { return elapsed(at, StaleAfter, now) }

// ahead reports whether a kept co-signature's time lies more than tlog.MaxAhead after its verification (TL-15). Only
// a state written before the rule holds one: it counts as stale (TL-9, TL-10) and the witness's next valid
// co-signature replaces it (newerCosig). Its size still counts for the witnessed size like any older co-signature's:
// the size the witness signed does not depend on its clock.
func ahead(w WitnessSeen) bool { return tlog.Ahead(w.Time, w.Seen) }

// SetWitnesses configures the witnesses this holder requires (TL-5): at most tlog.MaxWitnesses distinct kids and a
// threshold between 1 and their number (none and 0 switch witnesses off). Co-signatures verified before are kept
// for kids that stay configured. ErrInvalid otherwise.
func (e *Engine) SetWitnesses(kids []crypto.Kid, threshold uint64) error {
	if len(kids) > tlog.MaxWitnesses {
		return ErrInvalid
	}
	if threshold > uint64(len(kids)) {
		return ErrInvalid
	}
	if len(kids) > 0 {
		if threshold == 0 {
			return ErrInvalid
		}
	}
	sorted := slices.Clone(kids)
	slices.SortFunc(sorted, func(a, b crypto.Kid) int { return bytes.Compare(a[:], b[:]) })
	if len(slices.Compact(slices.Clone(sorted))) != len(sorted) {
		return ErrInvalid
	}
	return e.run(context.Background(), func(w *ClientState) error {
		t := tlogOf(w)
		next := make([]WitnessSeen, 0, len(sorted))
		for _, k := range sorted {
			old, _ := lookup(t.Witnesses, k[:], witnessKey)
			old.Kid = k
			next = append(next, old)
		}
		t.Witnesses, t.Threshold = next, threshold
		t.Witnessed = witnessed(t)
		return nil
	})
}

// witnessed returns the size covered by Threshold of the configured witnesses' co-signatures (TL-5).
func witnessed(t *TlogState) uint64 {
	sizes := make([]uint64, 0, len(t.Witnesses))
	for _, w := range t.Witnesses {
		sizes = append(sizes, w.Size)
	}
	return tlog.Witnessed(sizes, t.Threshold)
}

// SyncTransparency brings the view up to the server's tree and checks it (TL-3…TL-6a, TL-9): the leaves extend the
// view to the head (a smaller head or one the leaves do not produce is an alarm), the configured witnesses'
// co-signatures and a handed-over floor are compared with the view, the own account log and the logs of pinned
// accounts are compared with their logged sequences. A set alarm stops it with ErrTransparency until the user
// acknowledges it. ErrInvalid without a transparency transport.
func (e *Engine) SyncTransparency(ctx context.Context) (TransparencyStatus, error) {
	if e.cfg.Transparency == nil {
		return TransparencyStatus{}, ErrInvalid
	}
	err := e.runQuiet(ctx, func(w *ClientState) error { return e.syncTree(ctx, w) })
	return e.Transparency(), err
}

// runQuiet is run for an operation that usually changes nothing (a transparency sync without new leaves): a working
// copy equal to the persisted state is not written again (CS-4: the counter counts writes).
func (e *Engine) runQuiet(ctx context.Context, fn func(w *ClientState) error) error {
	before := e.st.Encode()
	var same bool
	err := e.run(ctx, func(w *ClientState) error {
		if err := fn(w); err != nil {
			return err
		}
		same = bytes.Equal(w.Encode(), before)
		if same {
			return errUnchanged
		}
		return nil
	})
	if same {
		return nil
	}
	return err
}

// errUnchanged ends a quiet operation without a write.
var errUnchanged = errors.New("sync: unchanged")

// AcceptTransparency acknowledges the alarm and the conflicts found so far (TL-7): the view is dropped, the
// baseline set to the server's current size and the tree scanned again from the first leaf. Conflicts below the
// baseline are no longer alarms; everything else is checked as in SyncTransparency.
func (e *Engine) AcceptTransparency(ctx context.Context) error {
	if e.cfg.Transparency == nil {
		return ErrInvalid
	}
	return e.run(ctx, func(w *ClientState) error { return e.resetTree(ctx, w) })
}

// AcknowledgeSwitch is TL-7a: after the user accepted a fork resolution of the own account log (03 FR-5,
// AcceptResolution), the tree holds the abandoned and the accepted branch from the fork point on. Unless an alarm is
// set that the fork does not explain (another kind than conflict or mismatch, or one about another account or the
// tree), the view is kept and brought up to the server's tree, the own account's conflicts logged so far are
// acknowledged (its tag's baseline, not the global one) and its positions from the abandoned seq of the newest own
// switch up to what the tree holds now are not compared any more; positions logged later are, and a later conflict
// is an alarm. Every other account's conflicts, the handed-over floor and the witnesses' co-signatures are checked as
// by SyncTransparency. ErrInvalid without a transparency transport or an accepted own switch; ErrTransparency while
// an alarm the fork does not explain is set (it is left as it is) or when the checks after the scan find one.
func (e *Engine) AcknowledgeSwitch(ctx context.Context) error {
	return e.acknowledgeOf(ctx, e.ownAccount(), nil)
}

// AcknowledgePeerSwitch is TL-7a for a pinned account whose pin the user moved (03 FR-12, AcceptPeerResolution): as
// AcknowledgeSwitch, for that account's tag and the newest switch of its pin (ErrInvalid without one).
func (e *Engine) AcknowledgePeerSwitch(ctx context.Context, account ID) error {
	id := accountLog(account)
	return e.acknowledgeOf(ctx, account, &id)
}

// acknowledgeOf acknowledges the newest switch of log (nil: the own account log) for the tag of account.
func (e *Engine) acknowledgeOf(ctx context.Context, account ID, log *logs.LogID) error {
	if e.cfg.Transparency == nil {
		return ErrInvalid
	}
	sw, ok := newestSwitch(e.st.Switches, log)
	if !ok {
		return ErrInvalid
	}
	tag := tagOf(account)
	if !switchAlarm(e.st.Tlog, tag) {
		return ErrTransparency
	}
	from := sw.Abandoned.Seq
	if err := e.run(ctx, func(w *ClientState) error { return e.acknowledgeSwitch(ctx, w, tag, from) }); err != nil {
		return err
	}
	return e.runQuiet(ctx, func(w *ClientState) error { return e.syncTree(ctx, w) })
}

// newestSwitch returns the newest switch of a log (nil: the own account log).
func newestSwitch(sws []Switch, log *logs.LogID) (Switch, bool) {
	for i := len(sws) - 1; i >= 0; i-- {
		if sameLog(sws[i].Log, log) {
			return sws[i], true
		}
	}
	return Switch{}, false
}

// sameLog reports whether two switch logs name the same log (nil: the own account log).
func sameLog(a, b *logs.LogID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// switchAlarm reports whether an alarm allows acknowledging a fork resolution: none, or one that the fork itself
// explains (a conflict or a mismatch of the own account).
func switchAlarm(t *TlogState, own tlog.Hash) bool {
	if t == nil {
		return true
	}
	if t.Alarm == nil {
		return true
	}
	if !oneOf(t.Alarm.Kind, AlarmConflict, AlarmMismatch) {
		return false
	}
	return t.Alarm.concerns(own)
}

// acknowledgeSwitch is the user's decision of TL-7a, kept even if the checks that follow it find an alarm about
// something else: it clears the own account's alarm, extends the view (a rollback or split is an alarm), acknowledges
// the own tag's conflicts and waives its positions from seq from on.
func (e *Engine) acknowledgeSwitch(ctx context.Context, w *ClientState, own tlog.Hash, from uint64) error {
	t := tlogOf(w)
	t.Alarm = nil
	if _, err := e.scan(ctx, w); err != nil {
		return err
	}
	t.View.Acknowledge(own)
	t.View.Waive(own, from)
	return nil
}

// resetTree drops the view and scans the tree again with the baseline at its current size (TL-7). The waivers of
// accepted fork resolutions (TL-7a: the own account's, and those of moved pins) are carried over: the user
// acknowledged them before.
func (e *Engine) resetTree(ctx context.Context, w *ClientState) error {
	t := tlogOf(w)
	waived := slices.Clone(t.View.Tags) // each tag's waiver (TL-7a: the own account's and moved pins')
	t.View, t.Alarm, t.Floor, t.Pending = tlog.NewView(), nil, nil, 0
	for i := range t.Witnesses { // their co-signatures were compared with the dropped view
		t.Witnesses[i] = WitnessSeen{Kid: t.Witnesses[i].Kid}
	}
	before := e.positions(w)
	head, err := e.scan(ctx, w)
	if err != nil {
		return err
	}
	t.Baseline = t.View.Size
	for _, tg := range waived {
		t.View.WaiveRange(tg.Tag, tg.WaiveFrom, tg.WaiveTo)
	}
	return e.checkTree(ctx, w, head, before)
}

// syncTree is one transparency sync on the working copy.
func (e *Engine) syncTree(ctx context.Context, w *ClientState) error {
	t := tlogOf(w)
	if t.Alarm != nil {
		return &alarmError{alarm: *t.Alarm, err: errors.New("acknowledge it first (symbolon transparency accept)")}
	}
	before := e.positions(w)
	head, err := e.scan(ctx, w)
	if err != nil {
		return err
	}
	if err := e.checkTree(ctx, w, head, before); err != nil {
		return err
	}
	if due(t, e.now()) { // only a due scan is recorded: one that is not leaves an unchanged state unwritten
		t.Scanned = e.now()
	}
	return nil
}

// TransparencyDue reports whether a routine refresh should sync the tree (TL-3b): no scan yet, an alarm to
// report, or ScanInterval passed since the last due scan.
func (e *Engine) TransparencyDue() bool {
	t := e.st.Tlog
	if t == nil {
		return true
	}
	if t.Alarm != nil {
		return true
	}
	return due(t, e.now())
}

func due(t *TlogState, now uint64) bool { return elapsed(t.Scanned, ScanInterval, now) }

// checkTree runs the checks of a transparency sync after the scan (TL-4…TL-6a, TL-9).
func (e *Engine) checkTree(ctx context.Context, w *ClientState, head tlog.Served, before map[ID]uint64) error {
	if err := e.cosigned(ctx, w, head); err != nil {
		return err
	}
	if err := e.reachFloor(ctx, w); err != nil {
		return err
	}
	if err := e.monitorOwn(ctx, w, before[e.ownAccount()]); err != nil {
		return err
	}
	if err := e.monitorPeers(w, before); err != nil {
		return err
	}
	e.pending(w)
	return nil
}

// positions returns, per monitored account, the number of entries validated before the head is fetched (TL-4a):
// the own account log's acknowledged entries (validated when the replica was restored or synced) and every pin's
// seen position.
func (e *Engine) positions(w *ClientState) map[ID]uint64 {
	out := map[ID]uint64{e.ownAccount(): acknowledged(e.cfg.Account)}
	for _, p := range w.Peers {
		out[p.Account.Account] = count(p.Seen)
	}
	return out
}

// count returns the number of entries up to a position (0 for none).
func count(r LogRef) uint64 {
	if isZero(r) {
		return 0
	}
	return r.Seq + 1
}

// scan fetches the server's head and the leaves beyond the view and extends the view (TL-3, TL-3a). It returns the
// served head for the co-signature check.
func (e *Engine) scan(ctx context.Context, w *ClientState) (tlog.Served, error) {
	t := tlogOf(w)
	head, err := e.cfg.Transparency.GetTreeHead(ctx)
	if err != nil {
		return tlog.Served{}, err
	}
	if head.Size < t.View.Size {
		return tlog.Served{}, e.alarm(w, AlarmRollback, head.Size, tlog.ErrRollback)
	}
	if head.Size > tlog.MaxViewLeaves {
		return tlog.Served{}, tlog.ErrTooLarge
	}
	leaves, err := e.leaves(ctx, t.View.Size, head.Size)
	if err != nil {
		return tlog.Served{}, err
	}
	v, err := t.View.Extend(tlog.NewHead(e.origin(), head.Size, head.Root), leaves)
	if errors.Is(err, tlog.ErrSplit) {
		return tlog.Served{}, e.alarm(w, AlarmSplit, head.Size, err)
	}
	if err != nil {
		return tlog.Served{}, err
	}
	if v.Size == t.View.Size {
		return head, nil // nothing new
	}
	before := t.View
	t.View = v
	if room(w) != nil { // CS-22: the scan stops, everything else goes on with the view as it was
		t.View = before
		return tlog.Served{}, tlog.ErrTooLarge
	}
	return head, nil
}

// leaves fetches the leaves from start to end in pages. A page that is empty or larger than asked for is
// ErrMalformed (the server refuses service; no alarm).
func (e *Engine) leaves(ctx context.Context, start, end uint64) ([][]byte, error) {
	var out [][]byte
	for i := start; i < end; {
		to := min(end, i+tlog.LeavesPage)
		page, err := e.cfg.Transparency.GetTreeLeaves(ctx, i, to)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return nil, ErrMalformed
		}
		if uint64(len(page)) > to-i {
			return nil, ErrMalformed
		}
		out = append(out, page...)
		i += uint64(len(page))
	}
	return out, nil
}

// alarm returns the alarm error of a check of the tree that failed at the view's size (TL-7).
func (e *Engine) alarm(w *ClientState, kind string, other uint64, err error) error {
	return &alarmError{alarm: Alarm{Kind: kind, At: e.now(), Size: tlogOf(w).View.Size, Other: other}, err: err}
}

// tagAlarm returns the alarm error of a check of one account (its tag) that failed at the view's size (TL-7).
func (e *Engine) tagAlarm(w *ClientState, kind string, tag tlog.Hash, err error) error {
	return &alarmError{alarm: Alarm{Kind: kind, At: e.now(), Size: tlogOf(w).View.Size, Tag: &tag}, err: err}
}

// compareHead compares a head with the view (TL-5a): a larger head is a rollback towards this holder, the same size
// needs the same root, a smaller head a consistency proof into the view. An empty head is not compared.
func (e *Engine) compareHead(ctx context.Context, w *ClientState, h TreeRef) error {
	v := tlogOf(w).View
	if h.Size == 0 {
		return nil
	}
	if h.Size > v.Size {
		return e.alarm(w, AlarmRollback, h.Size, tlog.ErrRollback)
	}
	var proof []tlog.Hash
	if h.Size < v.Size {
		p, err := e.cfg.Transparency.GetConsistencyProof(ctx, h.Size, v.Size)
		if err != nil {
			return err
		}
		proof = p
	}
	if err := tlog.VerifyConsistency(h.Size, v.Size, h.Root, v.Root, proof); err != nil {
		return e.alarm(w, AlarmSplit, h.Size, tlog.ErrSplit)
	}
	return nil
}

// cosigned checks the co-signatures of the configured witnesses (TL-5): each valid one is compared with the view
// (an inconsistent one is a split) and kept if it is newer than the witness's last; the witnessed size follows.
// Co-signatures of other keys, of another origin or that do not verify are ignored, and so are those whose time lies
// more than tlog.MaxAhead after this holder's clock (TL-15): their head is still compared with the view, since a
// signed head that does not fit the view is a split whatever its time.
func (e *Engine) cosigned(ctx context.Context, w *ClientState, head tlog.Served) error {
	t := tlogOf(w)
	now := e.now()
	for _, sc := range head.Cosigs {
		c, err := tlog.DecodeCosig(sc.Cosig)
		if err != nil {
			continue
		}
		kid, err := c.Verify(tlog.NewHead(e.origin(), sc.Size, sc.Root))
		if err != nil {
			continue
		}
		old, configured := lookup(t.Witnesses, kid[:], witnessKey)
		if !configured {
			continue
		}
		if err := e.compareHead(ctx, w, TreeRef{Size: sc.Size, Root: sc.Root}); err != nil {
			return err
		}
		if tlog.Ahead(c.Time, now) {
			continue
		}
		if !newerCosig(sc.Size, c.Time, old) {
			continue
		}
		t.Witnesses = upsert(t.Witnesses, WitnessSeen{Kid: kid, Size: sc.Size, Root: sc.Root, Time: c.Time,
			Seen: now}, witnessKey)
	}
	t.Witnessed = witnessed(t)
	return nil
}

// newerCosig reports whether a co-signature of size and time is newer than a witness's last: a larger size, or the
// same size and a later time or a last one whose time lay too far ahead (TL-15, ahead).
func newerCosig(size, time uint64, old WitnessSeen) bool {
	if size != old.Size {
		return size > old.Size
	}
	return time > old.Time || ahead(old)
}

// reachFloor compares a handed-over head with the view once the view reached it (TL-6a).
func (e *Engine) reachFloor(ctx context.Context, w *ClientState) error {
	t := tlogOf(w)
	if t.Floor == nil {
		return nil
	}
	if err := e.compareHead(ctx, w, *t.Floor); err != nil {
		return err
	}
	t.Floor = nil
	return nil
}

// hashes returns the entry hashes of entries.
func hashes(entries []*logs.Entry) []tlog.Hash {
	out := make([]tlog.Hash, 0, len(entries))
	for _, en := range entries {
		out = append(out, tlog.Hash(en.Hash()))
	}
	return out
}

// origin returns the server origin of tree heads (Config.Origin, else Config.Server).
func (e *Engine) origin() string {
	if e.cfg.Origin != "" {
		return e.cfg.Origin
	}
	return e.cfg.Server
}

// tagOf returns the transparency tag of an account (TL-1a).
func tagOf(account ID) tlog.Hash { return tlog.Tag(account) }

// monitorOwn compares the own account log with its logged sequence (TL-4): before entries must be logged, the
// acknowledged entries must agree with the logged ones, a longer logged sequence is fetched (the server must serve
// it: otherwise a rollback, TL-4c), and a conflict above the baseline is an alarm.
func (e *Engine) monitorOwn(ctx context.Context, w *ClientState, before uint64) error {
	t := tlogOf(w)
	tag := tagOf(e.ownAccount())
	if t.View.Conflicted(tag, t.Baseline) {
		return e.tagAlarm(w, AlarmConflict, tag, tlog.ErrConflict)
	}
	n, err := t.View.Monitor(tag, before, e.ownHashes())
	if err != nil {
		return e.monitorAlarm(w, tag, err)
	}
	if err := e.reachOwn(ctx, w, tag, n); err != nil {
		return err
	}
	t.View.SetChecked(tag, n)
	return nil
}

// ownHashes returns the entry hashes of the own account log's acknowledged entries.
func (e *Engine) ownHashes() []tlog.Hash {
	r := e.cfg.Account
	return hashes(r.Log().Entries()[:acknowledged(r)])
}

// reachOwn fetches the own account log when the tree holds more of its entries than the copy (TL-4c): the server
// must serve at least the logged ones, and they must agree with the logged sequence. Entries appended after the head
// was fetched may follow.
func (e *Engine) reachOwn(ctx context.Context, w *ClientState, tag tlog.Hash, n uint64) error {
	if n <= acknowledged(e.cfg.Account) {
		return nil
	}
	if _, err := e.syncAccount(ctx, w); err != nil {
		return err
	}
	if acknowledged(e.cfg.Account) < n {
		return e.tagAlarm(w, AlarmRollback, tag, tlog.ErrRollback)
	}
	if _, err := tlogOf(w).View.Monitor(tag, 0, e.ownHashes()); err != nil {
		return e.monitorAlarm(w, tag, err)
	}
	return nil
}

// monitorAlarm turns a failed comparison of an account (View.Monitor) into its alarm: unlogged entries or other
// entries.
func (e *Engine) monitorAlarm(w *ClientState, tag tlog.Hash, err error) error {
	if errors.Is(err, tlog.ErrUnlogged) {
		return e.tagAlarm(w, AlarmUnlogged, tag, err)
	}
	return e.tagAlarm(w, AlarmMismatch, tag, err)
}

// monitorPeers compares the logs of pinned accounts with their logged sequences (TL-4a, TL-4b, TL-4d): what was
// validated before must be logged, a conflict above the baseline is an alarm, and an account whose logged sequence
// grew since the last comparison is fetched and compared. A log the server no longer serves to this account is not
// compared (a former co-member is served a prefix only, 05 SH-2a: the key gate requires the full length, TL-8b).
func (e *Engine) monitorPeers(w *ClientState, before map[ID]uint64) error {
	t := tlogOf(w)
	for _, p := range slices.Clone(w.Peers) {
		id := p.Account.Account
		tag := tagOf(id)
		if t.View.Conflicted(tag, t.Baseline) {
			return e.tagAlarm(w, AlarmConflict, tag, tlog.ErrConflict)
		}
		checked, logged := t.View.Checked(tag)
		if logged < before[id] {
			return e.tagAlarm(w, AlarmUnlogged, tag, tlog.ErrUnlogged)
		}
		if checked == logged {
			continue
		}
		l, err := e.peer(id)
		if unreadable(err) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := t.View.Monitor(tag, before[id], hashes(l.Entries())); err != nil {
			return e.monitorAlarm(w, tag, err)
		}
		t.View.SetChecked(tag, min(logged, l.Len()))
	}
	return nil
}

// unreadable reports whether fetching an account log failed because the server does not serve it to this account.
func unreadable(err error) bool {
	if errors.Is(err, ErrForbidden) {
		return true
	}
	return errors.Is(err, ErrNotFound)
}

// pending records since when the own newest leaf is unwitnessed (TL-9; only with witnesses configured).
func (e *Engine) pending(w *ClientState) {
	t := tlogOf(w)
	_, last, _ := t.View.Logged(tagOf(e.ownAccount())) // the own tag holds the own log (monitorOwn)
	if !waiting(t, last) {
		t.Pending = 0
		return
	}
	if t.Pending == 0 {
		t.Pending = e.now()
	}
}

// waiting reports whether the leaf at index last lies at or above the witnessed size while witnesses are required.
func waiting(t *TlogState, last uint64) bool {
	if t.Threshold == 0 {
		return false
	}
	return last >= t.Witnessed
}

// logged is the key gate (TL-8): before key material is sealed to another account's identity from its validated
// log l, the view is brought up to date (once per operation), the alarm must be clear, and l must be exactly the
// logged sequence of the account, within the witnessed size when witnesses are required. Without a transparency
// transport it does nothing.
func (e *Engine) logged(account ID, l *logs.AccountLog) error {
	if e.cfg.Transparency == nil {
		return nil
	}
	w := e.call.w
	if !e.call.scanned {
		if err := e.syncTree(e.call.ctx, w); err != nil {
			return err
		}
		e.call.scanned = true
	}
	return e.gateError(e.covers(tlogOf(w), account, l))
}

// gate runs the key gate for a validated log l of account in an operation of its own.
func (e *Engine) gate(ctx context.Context, account ID, l *logs.AccountLog) error {
	return e.run(ctx, func(*ClientState) error { return e.logged(account, l) })
}

// gatedLog fetches another account's log and runs the key gate on it, in one operation.
func (e *Engine) gatedLog(ctx context.Context, account ID) (*logs.AccountLog, error) {
	var l *logs.AccountLog
	err := e.run(ctx, func(*ClientState) error {
		p, err := e.peer(account)
		if err != nil {
			return err
		}
		l = p
		return e.logged(account, p)
	})
	return l, err
}

// covers checks one account against the view (TL-8b, TL-8c).
func (e *Engine) covers(t *TlogState, account ID, l *logs.AccountLog) error {
	return t.View.Covers(tagOf(account), hashes(l.Entries()), t.Witnessed, t.Threshold)
}

// gateError maps the key gate's result after the view was brought up to date: a log served shorter than logged is a
// rollback (TP2; entries the server served but did not log, or other entries, were alarms of the scan already),
// entries not yet witnessed refuse the operation (ErrUnwitnessed).
func (e *Engine) gateError(err error) error {
	if errors.Is(err, tlog.ErrRollback) {
		return fmt.Errorf("%w: %w", ErrRollback, err)
	}
	return err
}

// persistAlarm writes the alarm of a failed operation to the persisted state (TL-7), replacing an older one (a failed
// acknowledgement leaves the alarm it found). A failure to write it leaves the state unchanged; the next sync finds
// the alarm again.
func (e *Engine) persistAlarm(err error) {
	var a *alarmError
	if !errors.As(err, &a) {
		return
	}
	if t := e.st.Tlog; t != nil {
		if t.Alarm != nil {
			if t.Alarm.key() == a.alarm.key() {
				return
			}
		}
	}
	_ = e.persist(func(st *ClientState) { tlogOf(st).Alarm = &a.alarm }) // the caller reports the alarm itself
}

// CheckOwn is the transparency verdict for a device that confirms itself by history (TL-10, 05 CF-7): no alarm, the
// own acknowledged log exactly logged, and with witnesses required the own newest leaf below the size covered by
// fresh co-signatures (verified by this holder within StaleAfter of its own clock and made by the witness within
// StaleAfter of it). Call it after SyncTransparency. ErrInvalid without a transparency transport or before a sync.
func (e *Engine) CheckOwn() error {
	if e.cfg.Transparency == nil {
		return ErrInvalid
	}
	t := e.st.Tlog
	if t == nil {
		return ErrInvalid
	}
	if t.Alarm != nil {
		return ErrTransparency
	}
	fresh := t.clone()
	now := e.now()
	for i, w := range fresh.Witnesses {
		if !recent(w, now) {
			fresh.Witnesses[i].Size = 0
		}
	}
	return fresh.View.Covers(tagOf(e.ownAccount()), e.ownHashes(), witnessed(fresh), fresh.Threshold)
}

// recent reports whether a co-signature was made and verified within StaleAfter of now, its time not too far ahead
// of its verification (TL-15).
func recent(w WitnessSeen, now uint64) bool {
	if stale(w.Seen, now) {
		return false
	}
	if ahead(w) {
		return false
	}
	return w.Time+StaleAfter > now
}

// viewRef returns the view's head for the own devices' gossip (TL-6), nil without a transparency state.
func viewRef(w *ClientState) *TreeRef {
	if w.Tlog == nil {
		return nil
	}
	return &TreeRef{Size: w.Tlog.View.Size, Root: w.Tlog.View.Root} // an empty view is not compared (compareHead)
}

// compareGossipTree compares another own device's view head with this holder's view (TL-6, TL-5a). A head larger than
// the view first brings the view up to the server's current tree (the other device may have scanned later). Without a
// transparency transport, a view or a reported head nothing is compared.
func (e *Engine) compareGossipTree(ctx context.Context, w *ClientState, h *TreeRef) error {
	if h == nil {
		return nil
	}
	if e.cfg.Transparency == nil {
		return nil
	}
	if w.Tlog == nil {
		return nil
	}
	if h.Size > w.Tlog.View.Size {
		err := e.syncTree(ctx, w)
		if errors.Is(err, tlog.ErrTooLarge) {
			return nil // this device cannot follow the tree so far; its own scan reports it (TL-3)
		}
		if err != nil {
			return err
		}
	}
	return e.compareHead(ctx, w, *h)
}

// HandoverTlog is the transparency part of a handover (07 §5, TL-6a): the giving device's view head, its witnesses
// and threshold.
type HandoverTlog struct {
	Head      TreeRef      `cbor:"head"`
	Witnesses []crypto.Kid `cbor:"witnesses"`
	Threshold uint64       `cbor:"threshold"`
}

// handoverTlog returns the transparency part of this holder's handover (nil without a view).
func handoverTlog(s *ClientState) *HandoverTlog {
	if s.Tlog == nil {
		return nil
	}
	h := &HandoverTlog{Head: TreeRef{Size: s.Tlog.View.Size, Root: s.Tlog.View.Root}, Witnesses: []crypto.Kid{},
		Threshold: s.Tlog.Threshold}
	for _, w := range s.Tlog.Witnesses {
		h.Witnesses = append(h.Witnesses, w.Kid)
	}
	return h
}

// check validates a received transparency part (ErrMalformed).
func (h *HandoverTlog) check() error {
	if len(h.Witnesses) > tlog.MaxWitnesses {
		return ErrMalformed
	}
	if !ascending(h.Witnesses, func(k crypto.Kid) []byte { return k[:] }) {
		return ErrMalformed
	}
	if h.Threshold > uint64(len(h.Witnesses)) {
		return ErrMalformed
	}
	return nil
}

// mergeTlog merges a handed-over transparency part (TL-6a): the witnesses and threshold if this holder has none
// configured, and the head as a floor (the larger of an existing floor and the head).
func mergeTlog(w *ClientState, h *HandoverTlog) {
	if h == nil {
		return
	}
	t := tlogOf(w)
	if len(t.Witnesses) == 0 {
		for _, k := range h.Witnesses {
			t.Witnesses = append(t.Witnesses, WitnessSeen{Kid: k})
		}
		t.Threshold = h.Threshold
	}
	if t.Floor != nil {
		if t.Floor.Size >= h.Head.Size {
			return
		}
	}
	f := h.Head
	t.Floor = &f
}
