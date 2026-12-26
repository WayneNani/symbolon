package harness_test

// Model-based simulation of several accounts and devices (spec/harness.md, "Simulation"). Random sequences of what
// clients do (write, sync, share, remove, change roles, rotate, add and remove devices) run interleaved, with devices
// that are offline for a while, requests and answers that get lost, other devices acting in the middle of an
// operation (lost races) and processes that end at any call and start again from their files. The reference is what the
// honest server holds, decoded independently (simHistory). Properties are named P1 to P6 as in spec/harness.md.
//
// The run in a pull request has a fixed seed; long runs use rapid's flags (docs/ci.md, nightly.yml):
//
//	go test ./testing/harness -run 'TestSimulation$' -rapid.checks=2000 -rapid.steps=60 -rapid.seed=$RANDOM -timeout 20m
//
// A failure prints the seed and a fail file (testdata/rapid/...) that repeats it.

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/cryptotest"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness"
)

// The run without flags, as in a pull request.
const (
	simSeed  = 1
	simSteps = 25
)

// Runs per group; simulation_race_test.go lowers them. One made-up chain rarely meets every rule, so barriers has more.
var (
	simChecks        = 5
	simBarrierChecks = 15
)

// simDefaults sets rapid's flags that were not given on the command line, until the test ends. The live heap is small,
// so the garbage collector may run less often.
func simDefaults(t *testing.T, checks int) {
	t.Helper()
	gc := debug.SetGCPercent(400)
	t.Cleanup(func() { debug.SetGCPercent(gc) })
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for name, value := range map[string]int{"rapid.seed": simSeed, "rapid.checks": checks, "rapid.steps": simSteps} {
		if given[name] {
			continue
		}
		f := flag.Lookup(name)
		old := f.Value.String()
		noErr(t, f.Value.Set(strconv.Itoa(value)))
		t.Cleanup(func() { noErr(t, f.Value.Set(old)) })
	}
}

func TestSimulation(t *testing.T) {
	simDefaults(t, simChecks)
	var start *simStart
	t.Run("start", func(t *testing.T) { start = newSimStart(t) })
	if start == nil {
		// -run selected one group: the start world is built all the same.
		start = newSimStart(t)
	}
	t.Run("vaults", func(t *testing.T) { simCheck(t, start, simVaults) })
	t.Run("devices", func(t *testing.T) { simCheck(t, start, simDevices) })
	t.Run("lies", func(t *testing.T) { simCheck(t, start, simLies) })
	t.Run("barriers", func(t *testing.T) {
		simDefaults(t, simBarrierChecks)
		simCheck(t, start, simBarriers)
	})
}

// simMode is what a group of runs exercises.
type simMode int

const (
	simVaults   simMode = iota // honest server: vaults, members, items
	simDevices                 // honest server: also adding and removing devices, account rotation
	simLies                    // the server lies until the end of the run
	simBarriers                // honest server: rights end and are released, made-up chains on copies (simulation_barrier_test.go)
)

func simCheck(t *testing.T, start *simStart, mode simMode) {
	total := map[string]int{}
	rapid.Check(t, func(rt *rapid.T) {
		cryptotest.SetGlobalRandom(t, 2) // repeatable; another stream than newSimStart, whose ids exist already
		w := start.run(&simT{Fatalf: rt.Fatalf, Logf: rt.Logf})
		w.play(rt, mode)
		for k, n := range w.stats {
			total[k] += n
		}
		total["runs"]++
	})
	t.Logf("%v", total)
	if mode == simBarriers && total["runs"] >= 15 &&
		(total[simStopped] == 0 || total[simLawful] == 0 || total["released"] == 0) {
		t.Errorf("the runs decide nothing about entries that name a head")
	}
}

// simOp is one operation of a device.
type simOp struct {
	what   string
	vault  logs.ID // zero: none in particular
	target logs.ID // the account it is about
	fn     func() error
}

// simBefore is what the server held about the vault of an operation and the acting account when it began.
type simBefore struct {
	role      logs.Role
	epoch     uint64
	identity  uint64 // epoch of the own account
	rotations uint64 // of all accounts
	unseen    bool   // objects of the own account that the device had not seen
	keyless   bool   // see simDevice.keyless
	owed      bool   // another member had not sent an envelope yet
}

func (w *sim) play(rt *rapid.T, mode simMode) {
	accounts := rapid.IntRange(2, 4).Draw(rt, "accounts")
	active := func() []*simDevice {
		var out []*simDevice
		for _, x := range w.devices {
			if !w.ended[x.authority()] && slices.IndexFunc(w.devices, func(y *simDevice) bool { return y.account == x.account }) < accounts && !x.busy {
				out = append(out, x)
			}
		}
		return out
	}
	names := []string{"write", "write", "write", "write", "sync", "sync", "sync", "grant", "revoke", "revoke", "role", "rotate",
		"accept", "restart", "network", "network", "vault"}
	switch mode {
	case simVaults:
		names = append(names, "ghost", "ghost")
	case simDevices:
		names = append(names, "pair", "remove", "remove", "identity", "identity")
	case simLies:
		w.lying = true
		names = append(names, "lie", "lie", "lie", "lie")
	case simBarriers:
		names = []string{"write", "write", "write", "sync", "sync", "grant", "revoke", "role", "rotate", "restart", "collude",
			"collude", "collude", "collude", "collude", "collude"}
		w.emptyVault()
		if rapid.Bool().Draw(rt, "releases") {
			names = append(names, "step down", "release", "release")
			x := w.devices[rapid.IntRange(0, 1).Draw(rt, "admin")]
			w.run(x, &simOp{what: "start", fn: x.start}, nil)
			w.run(x, w.stepDownAction(rt, x, w.vaults[rapid.IntRange(0, len(w.vaults)-1).Draw(rt, "vault")]), nil)
		}
	}
	var step func(depth int)
	step = func(depth int) {
		xs := active()
		if len(xs) == 0 {
			return
		}
		x := xs[rapid.IntRange(0, len(xs)-1).Draw(rt, "device")]
		name := rapid.SampledFrom(names).Draw(rt, "action")
		op := w.action(rt, x, name)
		if op == nil {
			return
		}
		var f *simFault
		if depth == 0 {
			f = w.fault(rt, func() { step(depth + 1) })
		}
		w.run(x, op, f)
	}
	rt.Repeat(map[string]func(*rapid.T){"step": func(*rapid.T) { step(0) }})
	w.settle()
}

// fault draws what goes wrong in an operation: nothing (half of the time), or something at one of its calls.
func (w *sim) fault(rt *rapid.T, race func()) *simFault {
	kind := rapid.SampledFrom([]simFaultKind{"", "", "", "", simRace, simRace, simLost, simAnswerLost, simDown, simCrash,
		simCrashAfter}).Draw(rt, "fault")
	if kind == "" {
		return nil
	}
	op := rapid.SampledFrom([]harness.Op{"", harness.OpPutHead, harness.OpAppendLog, harness.OpPutBlobs,
		harness.OpPutVaultEnvelope, harness.OpPutEnvelope, harness.OpSetVaultMember, harness.OpGetHeads,
		harness.OpGetLog}).Draw(rt, "at")
	limit := 2
	if op == "" {
		limit = 25
	}
	return &simFault{kind: kind, op: op, skip: rapid.IntRange(0, limit).Draw(rt, "skip"), race: race}
}

// run executes one operation of a device, with a fault, and checks what follows from it.
func (w *sim) run(x *simDevice, op *simOp, f *simFault) {
	w.clock += 60
	w.t.Logf("%s: %s", x.name, op.what)
	was := simBefore{role: w.past[0].now(op.vault, x.account), epoch: w.past[0].epoch(op.vault, math.MaxUint64),
		identity:  w.past[0].identity(x.account),
		rotations: w.rotations(),
		keyless:   op.vault != (logs.ID{}) && x.keyless(op.vault)}
	at := append([]logs.ID{x.personal()}, w.vaults...) // of a whole sync
	if op.vault != (logs.ID{}) {
		at = []logs.ID{op.vault}
	}
	was.owed = slices.ContainsFunc(at, func(v logs.ID) bool { return len(w.past[0].unsent(v, x.account)) > 0 })
	was.unseen = slices.ContainsFunc(at, func(v logs.ID) bool { return w.past[0].unseen(x.mark, v, x.account) })
	x.busy, x.link.fault = true, f
	err := func() (err error) {
		defer func() {
			if x.link.crashed {
				_ = recover() // the panic of simLink.crash
				x.link.crashed = false
				x.stop()
				err = errSimLink
			}
		}()
		return op.fn()
	}()
	x.busy, x.link.fault = false, nil
	if err != nil {
		w.t.Logf("  %s: %v", x.name, err)
	}
	w.stats[map[bool]string{true: "done", false: "failed"}[err == nil]]++
	if err != nil && (strings.HasPrefix(op.what, "grant") || strings.HasPrefix(op.what, "remove from")) {
		k := [2]logs.ID{op.vault, op.target}
		w.brokeOff[k] = append(w.brokeOff[k], x.account)
	}
	w.check(x)
	w.judge(x, op, was, err)
	x.behind = x.behind || err != nil
}

// action builds an operation of a device; nil if it cannot do it now.
func (w *sim) action(rt *rapid.T, x *simDevice, name string) *simOp {
	ctx := w.ctx
	if name == "network" {
		x.link.offline = !x.link.offline
		w.t.Logf("%s: offline %v", x.name, x.link.offline)
		return nil
	}
	if name == "lie" {
		w.lie(rt)
		return nil
	}
	if x.e == nil || name == "restart" {
		return &simOp{what: "start", fn: x.start}
	}
	if name == "accept" {
		if len(x.waiting) == 0 {
			return nil
		}
		v := x.waiting[rapid.IntRange(0, len(x.waiting)-1).Draw(rt, "vault")]
		return &simOp{what: "accept the owner of " + w.vaultName(v), vault: v, fn: func() error { return x.accept(v) }}
	}
	if name == "sync" {
		return &simOp{what: "sync", fn: func() error { _, err := x.refresh(); return err }}
	}
	if name == "vault" {
		if len(w.vaults) > 2 {
			return nil
		}
		return &simOp{what: "create a vault", fn: func() error {
			v, err := x.e.CreateVault(ctx, x.d, logs.VaultShared, nil)
			if len(w.past[0].log(logs.KindVault, v)) > 0 {
				w.vaults = append(w.vaults, v)
			}
			if err != nil {
				return err
			}
			x.vaults = append(x.vaults, v)
			return nil
		}}
	}
	if name == "pair" || name == "remove" || name == "identity" {
		return w.accountAction(rt, x, name)
	}
	vaults := x.vaults
	if name == "write" {
		vaults = append([]logs.ID{x.personal()}, vaults...)
	}
	if len(vaults) == 0 {
		return nil
	}
	if name == "ghost" {
		return w.ghostAction(rt, x)
	}
	if name == "collude" {
		return w.colludeAction(rt, x)
	}
	v := vaults[rapid.IntRange(0, len(vaults)-1).Draw(rt, "vault")]
	fresh := rapid.Bool().Draw(rt, "fresh")
	if name == "write" {
		if x.role(v) == logs.RoleRead {
			return nil // the clients offer no write
		}
		fresh = fresh || slices.Contains(x.stuck, v) // all of them sync first; this vault was not read at all
		return w.writeAction(rt, x, v, fresh)
	}
	if x.role(v) != logs.RoleAdmin {
		return nil // the clients offer the rest to admins only
	}
	if name == "step down" {
		return w.stepDownAction(rt, x, v)
	}
	if name == "release" {
		return &simOp{what: "release " + w.vaultName(v), vault: v, fn: func() error { return x.release(v) }}
	}
	synced := func(what string, target logs.ID, fn func() error) *simOp {
		return &simOp{what: what, vault: v, target: target, fn: func() error {
			if fresh {
				if err := x.syncVault(v); err != nil {
					return err
				}
			}
			return fn()
		}}
	}
	if name == "rotate" {
		return synced("rotate "+w.vaultName(v), logs.ID{}, func() error {
			return x.e.RotateVault(ctx, x.d, v)
		})
	}
	var members, others []logs.ID
	l := x.e.VaultLog(v)
	for _, y := range w.devices[:4] {
		if y.account == x.account {
			continue
		}
		if r, _ := l.RoleAt(y.account, l.Head()); r == logs.RoleNone {
			others = append(others, y.account)
		} else {
			members = append(members, y.account)
		}
	}
	list := members
	if name == "grant" {
		list = others
	}
	if len(list) == 0 {
		return nil
	}
	target := list[rapid.IntRange(0, len(list)-1).Draw(rt, "account")]
	at := fmt.Sprintf("%s: %s (fresh %v)", w.vaultName(v), w.accountName(target), fresh)
	if name == "revoke" {
		return synced("remove from "+at, target, func() error { return x.revoke(v, target) })
	}
	role := rapid.SampledFrom([]logs.Role{logs.RoleRead, logs.RoleWrite, logs.RoleAdmin}).Draw(rt, "role")
	if name == "grant" {
		return synced(fmt.Sprintf("grant %s on %s", role, at), target, func() error {
			return x.e.Grant(ctx, x.d, v, []sync.Share{{Account: target, Role: role}})
		})
	}
	return synced(fmt.Sprintf("set role %s on %s", role, at), target, func() error { return x.setRole(v, target, role) })
}

func (w *sim) writeAction(rt *rapid.T, x *simDevice, v logs.ID, fresh bool) *simOp {
	kind := rapid.SampledFrom([]string{"new", "change", "change", "change", "delete"}).Draw(rt, "write")
	var live []items.ID
	for _, t := range x.e.VaultState(v).Triples() {
		if rec := w.wrote[t.Blob]; rec == nil || rec.title != "" {
			live = append(live, t.Item)
		}
	}
	w.n++
	item, title := items.ID(logs.NewID()), fmt.Sprintf("write %d of %s", w.n, x.name)
	if kind != "new" && len(live) > 0 {
		// The order of the ids is random: the oldest writes come first, so that a run can be repeated.
		slices.SortStableFunc(live, func(a, b items.ID) int { return w.first(a) - w.first(b) })
		item = live[rapid.IntRange(0, len(live)-1).Draw(rt, "item")]
		if kind == "delete" {
			title = ""
		}
	}
	if w.first(item) == simNever {
		w.order[item] = w.n
	}
	return &simOp{what: fmt.Sprintf("%s item %d in %s (%q, fresh %v)", kind, w.first(item), w.vaultName(v), title, fresh),
		vault: v, fn: func() error { return x.write(v, item, title, fresh) }}
}

// simNever is the order of an item of the start world.
const simNever = 0

func (w *sim) first(i items.ID) int { return w.order[i] }

func (x *simDevice) accept(v logs.ID) error {
	o, err := x.e.VaultOffer(x.w.ctx, v)
	if err != nil {
		return err
	}
	if o.Owner.Account == nil {
		return sync.ErrNotFound
	}
	_, err = x.e.AcceptOwner(x.w.ctx, *o.Owner.Account)
	return err
}

// revoke removes an account from a vault. Reported as done, the removal and its rotation stand at the server.
func (x *simDevice) revoke(v, target logs.ID) error {
	w := x.w
	at := len(w.past[0].log(logs.KindVault, v))
	if _, err := x.layer().RevokeFrom(w.ctx, v, []logs.ID{target}); err != nil {
		return err
	}
	w.stats["revoked"]++
	h := w.past[0]
	gone, ok := h.lost(v, target, 0)
	for _, other := range w.past[1:] { // the branch the server may show the device
		if !ok {
			h = other
			gone, ok = h.lost(v, target, 0)
		}
	}
	if !ok {
		w.t.Fatalf("P3: %s reported that %s was removed from %s, but the log does not say so (since entry %d)", x.name,
			w.accountName(target), w.vaultName(v), at)
	}
	if !slices.ContainsFunc(h.log(logs.KindVault, v)[gone:], func(e *logs.Entry) bool { return e.Type == logs.TypeRotate }) {
		w.t.Fatalf("P3: %s removed %s from %s, but no rotation follows entry %d", x.name, w.accountName(target),
			w.vaultName(v), gone)
	}
	return nil
}

func (w *sim) accountAction(rt *rapid.T, x *simDevice, name string) *simOp {
	ctx := w.ctx
	var own []*simDevice // the other devices of the account
	for _, y := range w.devices {
		if y != x && y.account == x.account && !y.removed() {
			own = append(own, y)
		}
	}
	// An account operation that broke off ends the process, as in the CLI; the next start continues it.
	ends := func(what string, fn func() error) *simOp {
		return &simOp{what: what, fn: func() error {
			_, err := x.refresh() // 05 §6 step 1
			if err == nil {
				err = fn()
			}
			if err == nil {
				_, err = x.refresh() // as the apps do; the CLI's process ends
			}
			if err != nil {
				x.stop()
			}
			return err
		}}
	}
	switch name {
	case "pair":
		if len(own) > 1 {
			return nil
		}
		return ends("add a device", x.pairNew)
	case "remove":
		if len(own) == 0 {
			return nil
		}
		y := own[rapid.IntRange(0, len(own)-1).Draw(rt, "removed")]
		return ends("remove "+y.name, func() error {
			out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.personal()), y.authority())
			if err != nil {
				return err
			}
			if err := x.layer().RotatePublish(ctx, out, y.authority()); err != nil {
				return err
			}
			w.stats["device removed"]++
			return nil
		})
	default:
		return ends("rotate the account", func() error {
			before := simSigner{account: x.account, keys: x.d.Identity(), author: x.e.Author()}
			out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.personal()))
			if err != nil {
				return err
			}
			w.former[x.account] = append(w.former[x.account], before)
			if err := x.layer().RotatePublish(ctx, out); err != nil {
				return err
			}
			w.stats["account rotated"]++
			return nil
		})
	}
}

// pairNew adds a device to the account of x (05 §3). The network of the new device does not fail.
func (x *simDevice) pairNew() error {
	w, ctx := x.w, x.w.ctx
	w.n++
	y := &simDevice{w: w, name: fmt.Sprintf("%s-n%d", w.accountName(x.account), w.n), account: x.account,
		files: sync.NewMemStore(), twin: true} // a device of the world once it is paired
	tr := w.srv.Client(y.name, y.account)
	nd, err := account.StartPairing(x.account, y.options())
	if err != nil {
		return err
	}
	if err := x.e.OpenPairingWindow(ctx); err != nil {
		return err
	}
	poll, err := sync.StartPairing(ctx, tr, nd, x.account)
	if err != nil {
		return err
	}
	if err := x.e.ApprovePairing(ctx, x.d, nd.Code(), func(*account.PairingRequest) bool { return true }); err != nil {
		return err
	}
	d, handover, err := sync.FinishPairing(ctx, tr, nd, x.account, poll)
	if err != nil {
		return err
	}
	y.link = &simLink{Transport: tr, x: y}
	y.saved = d.Saved().Encode()
	if err := y.engine(d, d.Saved(), sync.StoredNew); err != nil {
		return err
	}
	if _, err := y.layer().MergeHandover(ctx, handover); err != nil {
		return err
	}
	y.mark, y.twin = y.stored(), false
	w.devices = append(w.devices, y)
	w.stats["device added"]++
	_, err = y.refresh()
	w.check(y)
	return err
}

// rotations counts the account rotations at the server.
func (w *sim) rotations() uint64 {
	per := map[logs.ID]uint64{}
	n := uint64(0)
	for _, x := range w.devices {
		if _, ok := per[x.account]; !ok {
			per[x.account] = w.past[0].identity(x.account)
			n += per[x.account]
		}
	}
	return n
}

// rotating reports whether a device of the account has not finished uploading a rotation (its journal, 05 RB-4).
func (w *sim) rotating(id logs.ID) bool {
	return slices.ContainsFunc(w.devices, func(x *simDevice) bool {
		raw, err := x.files.Load(devicelayer.FileJournal)
		return x.account == id && err == nil && len(raw) > 0
	})
}

// noAlarm checks that an error with an honest server is no alarm about the server (P5).
func (w *sim) noAlarm(x *simDevice, what string, err error) {
	if w.lying || x.twin {
		return
	}
	for _, alarm := range []error{sync.ErrRollback, sync.ErrFork, sync.ErrMissing, logs.ErrRollback, logs.ErrFork,
		items.ErrRollback, items.ErrFork, sync.ErrMalformed, items.ErrIntegrity} {
		if errors.Is(err, alarm) {
			w.t.Fatalf("P5: %s: %s: false alarm with an honest server: %v", x.name, what, err)
		}
	}
}

// judge checks the outcome of an operation with an honest server: P5, and that every other failure is one the clients
// explain (nothing fails for an unknown reason).
func (w *sim) judge(x *simDevice, op *simOp, was simBefore, err error) {
	if err == nil || w.lying {
		return
	}
	w.noAlarm(x, op.what, err)
	for _, known := range []error{errSimLink, errSimSession, errSimGone, sync.ErrConflict, sync.ErrMirror, sync.ErrForbidden,
		sync.ErrNotAccepted, sync.ErrRotationPending, devicelayer.ErrRotationOutstanding} {
		if errors.Is(err, known) {
			return
		}
	}
	h := w.past[0]
	if x.removed() {
		return // the device says so in one way or another
	}
	if errors.Is(err, logs.ErrAnchorPending) &&
		(w.rotations() > was.rotations || h.unanchored(append(w.vaults, x.personal())...)) {
		// A rotation whose re-anchoring is not finished yet (03 AN-1), or a whole one during the operation: the device
		// has the account log from after it and the vault from before it.
		return
	}
	outdated := x.d != nil && x.d.AKEpoch() < h.identity(x.account)
	if (outdated || w.rotating(x.account)) && (errors.Is(err, account.ErrIdentity) || errors.Is(err, account.ErrAK) ||
		errors.Is(err, account.ErrAKOutdated) || errors.Is(err, logs.ErrEnvelope)) {
		// The server has the rotation of another own device, but not yet all of its wraps and envelopes, or this
		// device has not synced its account since.
		return
	}
	if h.identity(x.account) > was.identity && errors.Is(err, account.ErrPersonalVault) {
		return // another own device rotated during the operation: this one has one of the two logs from before
	}
	if errors.Is(err, logs.ErrStaleIdentity) && (was.unseen || len(w.waits) > 0) {
		return // objects from before a rotation by another own device that this one has not synced (03 AN-2): sync first
	}
	if x.d != nil && x.d.Identity() == nil && errors.Is(err, sync.ErrNoKey) {
		return // the last sync took another own device's rotation in and broke off before the new identity (ID-K1)
	}
	owed := func(v logs.ID) bool { return was.owed || len(h.unsent(v, x.account)) > 0 } // it may arrive meanwhile
	if op.vault != (logs.ID{}) {
		if errors.Is(err, sync.ErrNoKey) && h.now(op.vault, x.account) == logs.RoleNone {
			return // the account was removed and the vault rotated; the server's mirror follows (05 RV-1)
		}
		if errors.Is(err, sync.ErrNoKey) && (x.behind || was.keyless || h.epoch(op.vault, math.MaxUint64) > was.epoch ||
			owed(op.vault)) {
			// The last sync broke off after the log, before the keys; or another admin rotated the vault between the
			// keys and the heads of this very operation; or the admin that owes the envelope has not finished (05 SH-9).
			return
		}
		// The client acted on an older state than the server's: its rights or the member's are others by now.
		need := logs.RoleWrite
		if op.target != (logs.ID{}) || strings.HasPrefix(op.what, "rotate") {
			need = logs.RoleAdmin
		}
		if errors.Is(err, logs.ErrUnauthorised) && min(simRank(was.role), simRank(h.now(op.vault, x.account))) < simRank(need) {
			return
		}
		member := h.now(op.vault, op.target) != logs.RoleNone
		if (errors.Is(err, logs.ErrMalformed) || errors.Is(err, sync.ErrInvalid)) && op.target == x.account &&
			w.lastAdmin(op.vault, x.account) {
			return // the other admin lost its role during the operation
		}
		if errors.Is(err, logs.ErrMalformed) && op.target != (logs.ID{}) && member == strings.HasPrefix(op.what, "grant") {
			return
		}
	}
	w.t.Fatalf("%s: %s: unexpected failure: %v", x.name, op.what, err)
}
