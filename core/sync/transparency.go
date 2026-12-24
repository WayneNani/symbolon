package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log of account logs (spec/20, TL-3…TL-10). The engine keeps a view of the server's tree in the client
// state (ClientState.Tlog), extends it from the leaves on every SyncTransparency, compares it with the account logs
// it validated (own and pinned), with the checkpoints the configured witnesses co-signed, with the heads of the own
// devices' gossip and with a handed-over floor, and gates key material sent to other accounts on it (TL-8). An
// alarm is written to the client state even though the operation that found it fails (TL-7) and stays until the
// user acknowledges it (AcceptTransparency). The tree has a generation, which only the user or a handover raises
// (CL-1, ConfirmGeneration).

// TransparencyTransport reaches the transparency log of the server (TL-12, TL-13). *client.Session and the harness
// implement it. Nothing it returns is trusted.
type TransparencyTransport interface {
	// GetTreeHead returns the size and root of the server's tree and the co-signers' records it relays. ErrInvalid if
	// the server's tree has another origin.
	GetTreeHead(ctx context.Context, origin string) (tlog.Served, error)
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
	// ErrGeneration: the server refuses the origin of this holder's generation of the tree (CL-1): it runs another one,
	// which the user confirms with ConfirmGeneration after the operator announced it. A server from before the C2SP
	// checkpoints answers the same.
	ErrGeneration Error = "sync: the server runs another generation of the transparency log, or is too old for this version"
)

// Alarm kinds (TL-7).
const (
	AlarmRollback = "rollback" // the tree, or a log the tree holds, is shorter than seen before
	AlarmSplit    = "split"    // a head that does not extend the view, or a new generation that changes a monitored log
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
	Generation uint64         `cbor:"generation,omitempty"` // of the tree, ≥ 1 (CL-1); 0 only in a state from before the checkpoints
	View       tlog.View      `cbor:"view"`
	Witnesses  []CosignerSeen `cbor:"witnesses"`        // the configured co-signers, sorted by name
	Threshold  uint64         `cbor:"threshold"`        // k (0: no witness required)
	PQMin      *uint64        `cbor:"pq_min,omitempty"` // set by the user; nil: the default (CO-6)
	Witnessed  uint64         `cbor:"witnessed"`        // the size covered by k co-signers (TL-5, CL-2)
	Baseline   uint64         `cbor:"baseline"`         // conflicts below this leaf index are acknowledged (TL-7)
	Floor      *TreeRef       `cbor:"floor,omitempty"`
	Alarm      *Alarm         `cbor:"alarm,omitempty"`
	Pending    uint64         `cbor:"pending,omitempty"` // since when the own newest leaf is unwitnessed (TL-9)
	Scanned    uint64         `cbor:"scanned,omitempty"` // the time of the last scan that was due (TL-3b)
	// Former holds the monitored accounts' logged entries of the generation before, sorted by tag, until the new tree
	// reached them (CL-1).
	Former []tlog.TagLog `cbor:"former,omitempty"`
	// Signed is the newest checkpoint with a line of the log key that fits the view, for the evidence of CL-5.
	Signed []byte `cbor:"signed,omitempty"`
}

// CosignerSeen is a configured co-signer (CO-1) and its newest checkpoint that counted for this holder: the size and
// root, the co-signer's time (CO-2) and this holder's time of the verification (0: none yet).
type CosignerSeen struct {
	Name string    `cbor:"name,omitempty"`
	Keys []string  `cbor:"keys,omitempty"` // verifier keys
	Size uint64    `cbor:"size"`
	Root tlog.Hash `cbor:"root"`
	Time uint64    `cbor:"time"`
	Seen uint64    `cbor:"seen"`
	Kid  []byte    `cbor:"kid,omitempty"` // only in a state from before the checkpoints, which upgrade drops
}

// cosigner returns the checked co-signer (TlogState.check, SetWitnesses).
func (w CosignerSeen) cosigner() tlog.Cosigner { return must(tlog.NewCosigner(w.Name, w.Keys)) }

// TreeRef is a tree head without its origin: a size and a root.
type TreeRef struct {
	Size uint64    `cbor:"size"`
	Root tlog.Hash `cbor:"root"`
}

// Alarm is a transparency alarm (TL-7): its kind, this holder's time, the view's size, the other size involved and
// the tag of the account it concerns (nil for an alarm about the tree: a rollback or split of it, or a state written
// before alarms named the account).
type Alarm struct {
	Kind     string     `cbor:"kind"`
	At       uint64     `cbor:"at"`
	Size     uint64     `cbor:"size"`
	Other    uint64     `cbor:"other"`
	Tag      *tlog.Hash `cbor:"tag,omitempty"`
	Evidence *Evidence  `cbor:"evidence,omitempty"`
}

// Evidence proves to a third party that the log key signed two trees that do not fit together (CL-5): Proof is the
// consistency proof from the tree of Small's size with root Root to the checkpoint Large, and Root is not Small's root.
// With equal sizes Root is Large's root and Proof is empty. It holds no leaf.
type Evidence struct {
	LogKey string      `cbor:"log_key"` // the verifier key of both checkpoints
	Small  []byte      `cbor:"small"`   // signed notes
	Large  []byte      `cbor:"large"`
	Root   tlog.Hash   `cbor:"root"`
	Proof  []tlog.Hash `cbor:"proof"`
}

// alarmKey is an alarm in comparable form.
type alarmKey struct {
	alarm  Alarm
	tag    tlog.Hash
	tagged bool
}

func (a Alarm) key() alarmKey {
	k := alarmKey{alarm: a}
	k.alarm.Tag, k.alarm.Evidence = nil, nil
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
	return &TlogState{Generation: 1, View: tlog.NewView(), Witnesses: []CosignerSeen{}}
}

// upgrade replaces a state from before the C2SP checkpoints, whose heads and witnesses had another format: only the alarm
// stays, until the user acknowledges it (20 §5.1).
func (t *TlogState) upgrade() *TlogState {
	if t.Generation != 0 {
		return t
	}
	n := newTlog()
	n.Alarm = t.Alarm
	return n
}

func cosignerKey(w CosignerSeen) []byte { return []byte(w.Name) }

func tagKey(t tlog.TagLog) []byte { return t.Tag[:] }

// check validates a decoded transparency state (ErrState).
func (t *TlogState) check() error {
	if err := t.View.Check(); err != nil {
		return ErrState
	}
	if checkCosigners(t.Witnesses, t.Threshold, t.PQMin) != nil {
		return ErrState
	}
	if !ascending(t.Former, tagKey) {
		return ErrState
	}
	if t.Witnessed > t.View.Size {
		return ErrState
	}
	return checkAlarm(t.Alarm)
}

// checkCosigners checks a configuration of co-signers (CO-1, CO-6): valid ones, sorted by name, with a quorum they can
// reach. ErrMalformed otherwise.
func checkCosigners(ws []CosignerSeen, k uint64, pqMin *uint64) error {
	if !ascending(ws, cosignerKey) {
		return ErrMalformed
	}
	cs := make([]tlog.Cosigner, 0, len(ws))
	for _, w := range ws {
		c, err := tlog.NewCosigner(w.Name, w.Keys)
		if err != nil {
			return ErrMalformed
		}
		cs = append(cs, c)
	}
	if quorum(cs, k, pqMin).Check(cs) != nil {
		return ErrMalformed
	}
	return nil
}

func quorum(cs []tlog.Cosigner, k uint64, pqMin *uint64) tlog.Quorum {
	q := tlog.Quorum{K: k, PQ: tlog.DefaultPQ(cs)}
	if pqMin != nil {
		q.PQ = *pqMin
	}
	return q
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
	On         bool             // the engine has a transparency transport
	Generation uint64           // of the tree (CL-1)
	Size       uint64           // the view's size
	Root       tlog.Hash        // the view's root
	Witnessed  uint64           // the size covered by Threshold co-signers, PQMin of them post-quantum capable
	Threshold  int              // witnesses required (0: none)
	PQMin      int              // post-quantum capable ones among them (CO-6)
	PQDefault  int              // what PQMin is unless the user sets it
	PQSet      bool             // the user set PQMin
	Witnesses  []WitnessStatus  // the configured witnesses
	Alarm      *Alarm           // the alarm, if any (TL-7)
	Conflicts  []ConflictStatus // the conflicts kept as evidence
	Baseline   uint64           // conflicts below this leaf index are acknowledged (TL-7)
	OwnStale   bool             // the own newest leaf is unwitnessed for more than StaleAfter (TL-9)
}

// ConflictStatus is a conflict kept as evidence and whether the user acknowledged it: below the baseline (TL-7) or,
// for the own account, by accepting a fork resolution (TL-7a).
type ConflictStatus struct {
	tlog.Conflict
	Acknowledged bool
}

// WitnessStatus is one configured witness: its newest checkpoint that counted and whether it is stale (TL-9). Problem
// says why the record that the last scan got does not count (CO-1, CO-2, CO-4), nil if it does or none was served.
type WitnessStatus struct {
	tlog.Cosigner
	Size    uint64
	Time    uint64
	Stale   bool
	Problem error
}

// Transparency returns the transparency status of the persisted state.
func (e *Engine) Transparency() TransparencyStatus {
	st := TransparencyStatus{On: e.cfg.Transparency != nil, Generation: 1}
	t := e.st.Tlog
	if t == nil {
		return st
	}
	now := e.now()
	st.Generation, st.Size, st.Root, st.Witnessed, st.Baseline, st.Alarm = t.Generation, t.View.Size, t.View.Root, t.Witnessed, t.Baseline, t.Alarm
	cs, q := t.cosigners()
	st.Threshold, st.PQMin = int(q.K), int(q.PQ)                     //nolint:gosec // G115: bounded by the configured witnesses
	st.PQDefault, st.PQSet = int(tlog.DefaultPQ(cs)), t.PQMin != nil //nolint:gosec // G115: 0 or 1
	for _, c := range t.View.Conflicts {
		st.Conflicts = append(st.Conflicts, ConflictStatus{Conflict: c, Acknowledged: t.View.Acknowledged(c, t.Baseline)})
	}
	for i, w := range t.Witnesses {
		st.Witnesses = append(st.Witnesses, WitnessStatus{Cosigner: cs[i], Size: w.Size, Time: w.Time,
			Stale: stale(w.Seen, now), Problem: e.cosigs[w.Name]})
	}
	if t.Pending != 0 {
		st.OwnStale = stale(t.Pending, now)
	}
	return st
}

// stale reports whether a time (0: never) lies StaleAfter or more before now, or was recorded while the clock ran
// ahead (elapsed).
func stale(at, now uint64) bool { return elapsed(at, StaleAfter, now) }

// SetWitnesses configures the witnesses this holder requires (TL-5, CL-2): co-signers that differ in name and key, at
// most tlog.MaxWitnesses, a threshold between 1 and their number (none and 0 switch witnesses off) and the number of
// post-quantum capable ones among the required (CO-6; nil: the default). The checkpoints a co-signer signed before are
// kept while its keys stay. ErrInvalid otherwise.
func (e *Engine) SetWitnesses(cs []tlog.Cosigner, threshold uint64, pqMin *uint64) error {
	next := make([]CosignerSeen, 0, len(cs))
	for _, c := range cs {
		next = append(next, CosignerSeen{Name: c.Name(), Keys: c.Keys()})
	}
	slices.SortFunc(next, func(a, b CosignerSeen) int { return strings.Compare(a.Name, b.Name) })
	if checkCosigners(next, threshold, pqMin) != nil {
		return ErrInvalid
	}
	return e.run(context.Background(), func(w *ClientState) error {
		t := tlogOf(w)
		for i, c := range next {
			if old, _ := lookup(t.Witnesses, cosignerKey(c), cosignerKey); slices.Equal(old.Keys, c.Keys) {
				next[i] = old
			}
		}
		t.Witnesses, t.Threshold, t.PQMin = next, threshold, pqMin
		t.Witnessed = witnessed(t)
		return nil
	})
}

// cosigners returns the configured co-signers and what is required of them.
func (t *TlogState) cosigners() ([]tlog.Cosigner, tlog.Quorum) {
	cs := make([]tlog.Cosigner, 0, len(t.Witnesses))
	for _, w := range t.Witnesses {
		cs = append(cs, w.cosigner())
	}
	return cs, quorum(cs, t.Threshold, t.PQMin)
}

// witnessed returns the size covered by the required co-signers (TL-5, CL-2).
func witnessed(t *TlogState) uint64 {
	cs, q := t.cosigners()
	sizes := make([]tlog.CosignedSize, 0, len(cs))
	for i, w := range t.Witnesses {
		sizes = append(sizes, tlog.CosignedSize{Size: w.Size, PostQuantum: cs[i].PostQuantum()})
	}
	return q.Witnessed(sizes)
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

// ConfirmGeneration moves this holder to generation n of the tree, a higher one than its own (CL-1), after the user
// confirmed the operator's announcement of it. The server must serve that generation (ErrGeneration, so that a mistyped
// number changes nothing). The view starts anew; what it held of the monitored accounts must reappear unchanged in the
// new tree: otherwise the decision stays and the check that follows raises a split alarm that names the account. An
// alarm that stood before stays. ErrInvalid for another n or without a transparency transport.
func (e *Engine) ConfirmGeneration(ctx context.Context, n uint64) error {
	if e.cfg.Transparency == nil {
		return ErrInvalid
	}
	err := e.run(ctx, func(w *ClientState) error {
		if n <= tlogOf(w).Generation {
			return ErrInvalid
		}
		e.enter(w, n)
		_, err := e.scan(ctx, w)
		return err
	})
	if err != nil {
		return err
	}
	return e.runQuiet(ctx, func(w *ClientState) error { return e.syncTree(ctx, w) })
}

// enter starts generation n (CL-1): the configured witnesses, the alarm and, for the continuity check, the logged
// entries of the monitored accounts stay; an entry list of an earlier generation stays while it is the longer one.
func (e *Engine) enter(w *ClientState, n uint64) {
	old := tlogOf(w)
	t := newTlog()
	t.Generation, t.Threshold, t.PQMin, t.Alarm, t.Former = n, old.Threshold, old.PQMin, old.Alarm, slices.Clone(old.Former)
	t.Witnesses = unseen(old.Witnesses)
	for account := range e.positions(w) {
		tag := tagOf(account)
		now, _ := lookup(old.View.Tags, tag[:], tagKey)
		if before, _ := lookup(t.Former, tag[:], tagKey); len(now.Entries) > len(before.Entries) {
			t.Former = upsert(t.Former, now, tagKey)
		}
	}
	w.Tlog = t
}

// unseen returns the co-signers without the checkpoints they signed.
func unseen(ws []CosignerSeen) []CosignerSeen {
	out := make([]CosignerSeen, 0, len(ws))
	for _, w := range ws {
		out = append(out, CosignerSeen{Name: w.Name, Keys: w.Keys})
	}
	return out
}

// forget drops what the generation before held of an account: the user acknowledged that the new tree differs.
func (t *TlogState) forget(tag tlog.Hash) {
	t.Former = slices.DeleteFunc(slices.Clone(t.Former), func(f tlog.TagLog) bool { return f.Tag == tag })
}

// continuity checks that the new tree holds the entries that the generation before held of the monitored accounts
// (CL-1), as far as it reaches; waived positions stay waived (TL-7a). Another entry is a split alarm that names the
// account.
func (e *Engine) continuity(w *ClientState) error {
	t := tlogOf(w)
	var left []tlog.TagLog
	for _, f := range t.Former {
		t.View.WaiveRange(f.Tag, f.WaiveFrom, f.WaiveTo)
		before, _, _ := (&tlog.View{Tags: []tlog.TagLog{f}}).Logged(f.Tag)
		n, err := t.View.Monitor(f.Tag, 0, before)
		if err != nil {
			return e.tagAlarm(w, AlarmSplit, f.Tag, err)
		}
		if n < uint64(len(before)) {
			left = append(left, f)
		}
	}
	t.Former = left
	return nil
}

// AcknowledgeSwitch is TL-7a: after the user accepted a fork resolution of the own account log (03 FR-5,
// AcceptResolution), the tree holds the abandoned and the accepted branch from the fork point on. Unless an alarm is
// set that the fork does not explain (one about another account or the tree, or a rollback or unlogged entries), the
// view is kept and brought up to the server's tree, the own account's conflicts logged so far are acknowledged (its
// tag's baseline, not the global one) and its positions from the abandoned seq of the newest own switch up to what
// the tree holds now are not compared any more; positions logged later are, and a later conflict is an alarm. Every
// other account's conflicts, the handed-over floor and the witnesses' co-signatures are checked as by
// SyncTransparency. ErrInvalid without a transparency transport or an accepted own switch; ErrTransparency while an
// alarm the fork does not explain is set (it is left as it is) or when the checks after the scan find one.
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
// explains (a conflict or a mismatch of the own account, or a split of it: another entry than in the generation before,
// CL-1).
func switchAlarm(t *TlogState, own tlog.Hash) bool {
	if t == nil {
		return true
	}
	if t.Alarm == nil {
		return true
	}
	if !oneOf(t.Alarm.Kind, AlarmConflict, AlarmMismatch, AlarmSplit) {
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
	t.forget(own)
	return nil
}

// resetTree drops the view and scans the tree again with the baseline at its current size (TL-7). The waivers of
// accepted fork resolutions (TL-7a: the own account's, and those of moved pins) are carried over: the user
// acknowledged them before.
func (e *Engine) resetTree(ctx context.Context, w *ClientState) error {
	t := tlogOf(w)
	if a := t.Alarm; a != nil && a.Kind == AlarmSplit && a.Tag != nil {
		t.forget(*a.Tag) // the user saw that the new generation differs for this account (CL-1)
	}
	waived := slices.Clone(t.View.Tags) // each tag's waiver (TL-7a: the own account's and moved pins')
	t.View, t.Alarm, t.Floor, t.Pending, t.Signed = tlog.NewView(), nil, nil, 0, nil
	t.Witnesses = unseen(t.Witnesses) // their checkpoints were compared with the dropped view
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

// checkTree runs the checks of a transparency sync after the scan (TL-4…TL-6a, TL-9, CL-1).
func (e *Engine) checkTree(ctx context.Context, w *ClientState, head tlog.Served, before map[ID]uint64) error {
	if err := e.continuity(w); err != nil {
		return err
	}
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
	origin, err := e.treeOrigin(t)
	if err != nil {
		return tlog.Served{}, err
	}
	head, err := e.cfg.Transparency.GetTreeHead(ctx, origin)
	if errors.Is(err, ErrInvalid) { // the origin is all it can refuse
		return tlog.Served{}, fmt.Errorf("%w (this device: %d)", ErrGeneration, t.Generation)
	}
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
	v, err := t.View.Extend(tlog.Checkpoint{Origin: origin, Size: head.Size, Root: head.Root}, leaves)
	if errors.Is(err, tlog.ErrSplit) {
		return tlog.Served{}, e.prove(ctx, t, head.Checkpoint, head.LogKey, e.alarm(w, AlarmSplit, head.Size, err))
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

// cosigned checks the records of the configured co-signers (TL-5, CO-1…CO-4): a checkpoint of this holder's origin that
// all keys of the co-signer signed is compared with the view (an inconsistent one is a split) and kept if it is newer
// than the co-signer's last; the witnessed size follows. A record whose time does not count (TL-15, CO-2) is compared
// all the same: a co-signed checkpoint that does not fit the view is a split whatever its time. Every other record is
// left out, with its reason in the status.
func (e *Engine) cosigned(ctx context.Context, w *ClientState, head tlog.Served) error {
	t := tlogOf(w)
	now := e.now()
	e.cosigs = map[string]error{}
	if n, signed, _ := e.logSigned(t, head.Checkpoint, head.LogKey); signed && (TreeRef{Size: n.Size, Root: n.Root}) == t.ref() {
		e.keepSigned(t, n)
	}
	for _, r := range head.Records {
		old, configured := lookup(t.Witnesses, []byte(r.Name), cosignerKey)
		if !configured {
			continue
		}
		n, signed, err := e.logSigned(t, r.Note, head.LogKey)
		if err != nil {
			e.cosigs[r.Name] = err
			continue
		}
		time, err := n.Cosigned(old.cosigner(), now)
		e.cosigs[r.Name] = err
		if errors.Is(err, tlog.ErrSignature) || errors.Is(err, tlog.ErrUncosigned) {
			continue
		}
		if split := e.compareHead(ctx, w, TreeRef{Size: n.Size, Root: n.Root}); split != nil {
			return e.prove(ctx, t, r.Note, head.LogKey, split)
		}
		if signed {
			e.keepSigned(t, n)
		}
		if err != nil || !newerCosig(n.Size, time, old) {
			continue
		}
		t.Witnesses = upsert(t.Witnesses, CosignerSeen{Name: old.Name, Keys: old.Keys, Size: n.Size, Root: n.Root, Time: time,
			Seen: now}, cosignerKey)
	}
	t.Witnessed = witnessed(t)
	return nil
}

// newerCosig reports whether a co-signed checkpoint of size and time is newer than a co-signer's last: a larger size, or
// the same size and a later time.
func newerCosig(size, time uint64, old CosignerSeen) bool {
	if size != old.Size {
		return size > old.Size
	}
	return time > old.Time
}

// logSigned parses a note of this holder's origin (CP-3) and reports whether it has a valid line of the log key that the
// server names (LK-4; false without a key). An invalid line of that key is ErrMalformed (CO-4).
func (e *Engine) logSigned(t *TlogState, note []byte, logKey string) (tlog.Note, bool, error) {
	n, err := tlog.ParseNote(note, must(e.treeOrigin(t))) // the scan before used it
	if err != nil {
		return tlog.Note{}, false, err
	}
	key, err := tlog.ParseVerifierKey(logKey)
	if err != nil {
		return n, false, nil
	}
	signed, err := n.CheckLog(key)
	return n, signed, err
}

// logLine returns the note with the lines of the log key alone.
func logLine(n tlog.Note) []byte {
	n.Lines = slices.DeleteFunc(slices.Clone(n.Lines), func(l tlog.Line) bool { return l.Name != n.Origin })
	return n.Encode()
}

// keepSigned keeps a log-signed checkpoint that fits the view for the evidence of CL-5 if it is larger than the last.
func (e *Engine) keepSigned(t *TlogState, n tlog.Note) {
	if old, _, _ := e.logSigned(t, t.Signed, ""); n.Size > old.Size {
		t.Signed = logLine(n)
	}
}

// prove returns the alarm about a head that does not fit the view, with the evidence of CL-5 if the log key signed both
// that head (the note other) and an own checkpoint, and the server serves what joins the leaves of the smaller tree to
// the larger one.
func (e *Engine) prove(ctx context.Context, t *TlogState, other []byte, logKey string, found error) error {
	var a *alarmError
	if !errors.As(found, &a) {
		return found
	}
	small, own, _ := e.logSigned(t, t.Signed, logKey)
	large, signed, _ := e.logSigned(t, other, logKey)
	if !own || !signed {
		return found
	}
	if small.Size >= large.Size { // of one size, the server serves the own tree
		small, large = large, small
	}
	root, proof, err := e.prefix(ctx, small.Size, large.Checkpoint)
	if err == nil && root != small.Root {
		a.alarm.Evidence = &Evidence{LogKey: logKey, Small: logLine(small), Large: logLine(large), Root: root, Proof: proof}
	}
	return found
}

// prefix returns the root of the first size leaves of the tree of c and the consistency proof from there, as the server
// serves them. The proof decides: an answer that is missing or malformed gives a root that it does not join to c.
func (e *Engine) prefix(ctx context.Context, size uint64, c tlog.Checkpoint) (tlog.Hash, []tlog.Hash, error) {
	leaves, _ := e.leaves(ctx, 0, size)
	var f tlog.Frontier
	for _, b := range leaves {
		l, _ := tlog.DecodeLeaf(b)
		f.Append(l.Hash())
	}
	proof, _ := e.cfg.Transparency.GetConsistencyProof(ctx, size, c.Size)
	return f.Root(), proof, tlog.VerifyConsistency(size, c.Size, f.Root(), c.Root, proof)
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

// treeOrigin computes the origin of this holder's generation of the tree from the server URL (CP-1, CL-1).
func (e *Engine) treeOrigin(t *TlogState) (string, error) {
	return tlog.Origin(e.cfg.Server, t.Generation)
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
// StaleAfter of it; CL-2: as many post-quantum capable ones as required). Call it after SyncTransparency. ErrInvalid
// without a transparency transport or before a sync.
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

// recent reports whether a co-signature was made and verified within StaleAfter of now.
func recent(w CosignerSeen, now uint64) bool {
	if stale(w.Seen, now) {
		return false
	}
	return w.Time+StaleAfter > now
}

// GossipTree is the head of a view in the own devices' gossip with the tree's generation (TL-6, CL-4).
type GossipTree struct {
	N uint64 `cbor:"n,omitempty"` // 0 only in a record of a device from before the checkpoints
	TreeRef
}

// viewRef returns the view's head for the own devices' gossip (TL-6), nil without a transparency state.
func viewRef(w *ClientState) *GossipTree {
	if w.Tlog == nil {
		return nil
	}
	return &GossipTree{N: w.Tlog.Generation, TreeRef: w.Tlog.ref()} // an empty view is not compared (compareHead)
}

func (t *TlogState) ref() TreeRef { return TreeRef{Size: t.View.Size, Root: t.View.Root} }

// compareGossipTree compares another own device's view head with this holder's view (TL-6, TL-5a). A head larger than
// the view first brings the view up to the server's current tree (the other device may have scanned later). Without a
// transparency transport, a view or a reported head nothing is compared, nor is a head of another generation (CL-4).
func (e *Engine) compareGossipTree(ctx context.Context, w *ClientState, h *GossipTree) error {
	if h == nil {
		return nil
	}
	if e.cfg.Transparency == nil {
		return nil
	}
	if w.Tlog == nil {
		return nil
	}
	if h.N != w.Tlog.Generation {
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
	return e.compareHead(ctx, w, h.TreeRef)
}

// HandoverTlog is the transparency part of a handover (07 §5, TL-6a, CL-4): the giving device's generation, view head,
// witnesses, threshold and, if its user set it, pq_min.
type HandoverTlog struct {
	Generation uint64             `cbor:"generation"`
	Head       TreeRef            `cbor:"head"`
	Witnesses  []HandoverCosigner `cbor:"witnesses"`
	Threshold  uint64             `cbor:"threshold"`
	PQMin      *uint64            `cbor:"pq_min,omitempty"`
}

// HandoverCosigner is a configured co-signer in a handover.
type HandoverCosigner struct {
	Name string   `cbor:"name"`
	Keys []string `cbor:"keys"`
}

// handoverTlog returns the transparency part of this holder's handover (nil without a view).
func handoverTlog(s *ClientState) *HandoverTlog {
	t := s.Tlog
	if t == nil {
		return nil
	}
	h := &HandoverTlog{Generation: t.Generation, Head: t.ref(), Witnesses: []HandoverCosigner{}, Threshold: t.Threshold,
		PQMin: t.PQMin}
	for _, w := range t.Witnesses {
		h.Witnesses = append(h.Witnesses, HandoverCosigner{Name: w.Name, Keys: w.Keys})
	}
	return h
}

// cosigners returns the handed-over co-signers as a state keeps them.
func (h *HandoverTlog) cosigners() []CosignerSeen {
	out := make([]CosignerSeen, 0, len(h.Witnesses))
	for _, w := range h.Witnesses {
		out = append(out, CosignerSeen{Name: w.Name, Keys: w.Keys})
	}
	return out
}

// check validates a received transparency part (ErrMalformed).
func (h *HandoverTlog) check() error {
	if h.Generation == 0 {
		return ErrMalformed
	}
	return checkCosigners(h.cosigners(), h.Threshold, h.PQMin)
}

// mergeTlog merges a handed-over transparency part (TL-6a, CL-4): a higher generation, which the giver's user confirmed;
// the witnesses with what is required of them if this holder has none configured; and the head as a floor (the larger of
// an existing floor and the head) unless it is of an older generation.
func (e *Engine) mergeTlog(w *ClientState, h *HandoverTlog) {
	if h == nil {
		return
	}
	t := tlogOf(w)
	if len(t.Witnesses) == 0 {
		t.Witnesses, t.Threshold, t.PQMin = h.cosigners(), h.Threshold, h.PQMin
	}
	if h.Generation < t.Generation {
		return
	}
	if h.Generation > t.Generation {
		e.enter(w, h.Generation)
		t = w.Tlog
	}
	if t.Floor != nil {
		if t.Floor.Size >= h.Head.Size {
			return
		}
	}
	f := h.Head
	t.Floor = &f
}
