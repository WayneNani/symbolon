package harness_test

// The world of the simulation (simulation_test.go): an org with four accounts and six devices, built once and copied
// for every run, and the simulated device: a client process over its files (client state, journal, device record) that
// works like the CLI and the apps (internal/devicelayer) and can stop at any point and start again from its files.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/cryptotest"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var simStateKey = bytes.Repeat([]byte{0x17}, 32)

// simSeat is a device of the start world: its files as they are on disk.
type simSeat struct {
	name    string
	account logs.ID
	saved   []byte
	state   []byte
}

// simStart is the world every run starts from. Runs copy it (memserver.CloneWithClock) and never change it.
type simStart struct {
	clock  uint64
	back   *memserver.Server
	org    logs.OrgRef
	vaults []logs.ID
	seats  []simSeat
}

// newSimStart builds the start world: the org of alice with bob, carol and dave; alice and bob have two devices. The
// first vault is alice's (bob admin, carol write, dave read), the second bob's (alice admin, carol write), whose owner
// carol has not accepted (05 SH-11). The ids are the same in every process, so that a run can be repeated.
func newSimStart(t *testing.T) *simStart {
	t.Helper()
	cryptotest.SetGlobalRandom(t, 1)
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol, dave := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice), f.join(t, "dave", alice, alice)
	first := shareWith(t, alice, logs.RoleAdmin, bob)
	noErr(t, alice.e.Grant(n.ctx, alice.d, first, []sync.Share{{Account: acctOf(carol), Role: logs.RoleWrite},
		{Account: acctOf(dave), Role: logs.RoleRead}}))
	second := shareWith(t, bob, logs.RoleAdmin, alice)
	noErr(t, bob.e.Grant(n.ctx, bob.d, second, []sync.Share{{Account: acctOf(carol), Role: logs.RoleWrite}}))
	for _, x := range []*device{alice, bob, carol, dave} {
		mustRead(t, x, first, 1)
		noErr(t, x.sync())
	}
	alice.accepts(bob)
	mustRead(t, alice, second, 1)
	mustRead(t, bob, second, 1)
	phone, tablet := alice.pair("alice-2"), bob.pair("bob-2")
	s := &simStart{clock: n.clock, back: n.back, org: f.org, vaults: []logs.ID{first, second}}
	for i, x := range []*device{alice, bob, carol, dave, phone, tablet} {
		noErr(t, x.sync())
		state, err := x.store.Load(sync.StateFile)
		noErr(t, err)
		s.seats = append(s.seats, simSeat{name: []string{"alice-1", "bob-1", "carol-1", "dave-1", "alice-2", "bob-2"}[i],
			account: acctOf(x), saved: x.d.Saved().Encode(), state: state})
	}
	return s
}

// sim is one run: the server, what may be lied about, the devices and what they wrote.
type sim struct {
	t       *simT
	ctx     context.Context
	clock   uint64
	back    *memserver.Server // the honest server
	srv     *harness.Server
	org     logs.OrgRef
	vaults  []logs.ID
	devices []*simDevice
	past    []*simHistory         // the honest history first, then every branch the server showed
	lying   bool                  // the server may lie in this run
	told    map[*simDevice]string // what the server's last lie to a device was
	lasting bool                  // it told a lie that honest answers do not take back: another branch
	ended   map[logs.ID]bool
	wrote   map[items.Hash]*simWrite  // every sealed revision
	signed  map[items.Hash]*simDevice // who uploaded a head
	pending []*simWrite               // confirmed since the last check, or since the start if the server lies
	stored  int                       // how many of pending are known to be stored
	order   map[items.ID]int          // items in the order of their first write
	waits   map[logs.ID]bool          // vaults that wait for a decision of their admins (crossed)
	checked map[logs.ID]int           // heads of the honest chain that chains has checked
	former  map[logs.ID][]simSigner   // the identities that an account replaced
	n       int
	stats   map[string]int

	unsettled map[[2]logs.ID]bool      // a role change of an account in a vault that broke off (setRole leaves no follow-up)
	oldRole   map[[2]logs.ID]bool      // the last role of an account in a vault was set after an older log that the server showed
	brokeOff  map[[2]logs.ID][]logs.ID // accounts whose grant to or removal of an account in a vault failed, perhaps after it set the role
}

// simT is what the simulation needs of a test (rapid.T is no testing.TB).
type simT struct {
	Fatalf func(format string, args ...any)
	Logf   func(format string, args ...any)
}

// simWrite is a revision that a device sealed.
type simWrite struct {
	by        *simDevice
	vault     logs.ID
	item      items.ID
	title     string // "" for a tombstone
	log       uint64 // the vault-log position it names
	epoch     uint64
	confirmed bool // the client reported the write as done
}

func (s *simStart) run(t *simT) *sim {
	w := &sim{t: t, ctx: context.Background(), clock: s.clock, org: s.org, vaults: slices.Clone(s.vaults),
		ended: map[logs.ID]bool{}, wrote: map[items.Hash]*simWrite{}, signed: map[items.Hash]*simDevice{}, order: map[items.ID]int{},
		checked: map[logs.ID]int{}, waits: map[logs.ID]bool{}, former: map[logs.ID][]simSigner{}, told: map[*simDevice]string{}, stats: map[string]int{}, unsettled: map[[2]logs.ID]bool{},
		oldRole: map[[2]logs.ID]bool{}, brokeOff: map[[2]logs.ID][]logs.ID{}}
	w.back = s.back.CloneWithClock(func() uint64 { return w.clock })
	w.srv = harness.New(w.back)
	w.past = []*simHistory{newSimHistory(w.back, s.org.Org)}
	for _, st := range s.seats {
		w.seat(st)
	}
	return w
}

// seat adds a device that is not running yet.
func (w *sim) seat(s simSeat) *simDevice {
	x := &simDevice{w: w, name: s.name, account: s.account, files: sync.NewMemStore(), saved: s.saved}
	_ = x.files.Save(sync.StateFile, s.state) // a MemStore takes every name
	x.link = &simLink{Transport: w.srv.Client(s.name, s.account), x: x}
	x.mark = x.stored()
	w.devices = append(w.devices, x)
	return x
}

// simDevice is one device: its files, and the running client (nil while the process does not run).
type simDevice struct {
	w       *sim
	name    string
	account logs.ID
	files   *sync.MemStore // client state and journal
	saved   []byte         // the device record
	link    *simLink
	mark    *sync.ClientState // the stored state as last checked
	decoded simDecoded
	busy    bool
	behind  bool // an operation failed since the last complete sync
	twin    bool // a copy for an experiment: not one of the world's devices

	d       *account.Device
	e       *sync.Engine
	vaults  []logs.ID // the shared vaults of the last refresh
	waiting []logs.ID // those whose owner is not accepted
	stuck   []logs.ID // of vaults, those that wait for a release (03 AN-4), and those with entries of an old own identity
}

func (x *simDevice) options() account.Options { return logsOpts(x.name) }

// stored returns the client state on disk.
func (x *simDevice) stored() *sync.ClientState {
	raw, err := x.files.Load(sync.StateFile)
	if err != nil {
		x.w.t.Fatalf("%s: no stored state: %v", x.name, err)
	}
	if c := &x.decoded; c.state != nil && bytes.Equal(c.file, raw) && bytes.Equal(c.record, x.saved) {
		return c.state
	}
	s, err := account.DecodeSaved(x.saved)
	if err != nil {
		x.w.t.Fatalf("%s: the device record: %v", x.name, err)
	}
	st, err := sync.OpenState(simStateKey, s.Authority, raw)
	if err != nil {
		x.w.t.Fatalf("%s: the stored state does not open: %v", x.name, err)
	}
	x.decoded = simDecoded{file: raw, record: x.saved, state: st}
	return st
}

// simDecoded is the last result of stored with the bytes it came from; it is only read.
type simDecoded struct {
	file, record []byte
	state        *sync.ClientState
}

// stop ends the process; only the files stay.
func (x *simDevice) stop() { x.d, x.e, x.vaults, x.waiting, x.stuck = nil, nil, nil, nil, nil }

// start opens the device from its files as a new process does (cmd/symbolon load), and syncs it.
func (x *simDevice) start() error {
	x.stop()
	err := x.open()
	if err != nil {
		x.stop()
	}
	return err
}

func (x *simDevice) open() error {
	j, applied, err := x.load()
	if err != nil {
		return err
	}
	if err := x.layer().SettleJournal(x.w.ctx, j, applied); err != nil {
		return err
	}
	if _, err := x.refresh(); err != nil {
		return err
	}
	if applied {
		if err := x.layer().Reanchor(x.w.ctx); err != nil {
			return fmt.Errorf("re-anchoring: %w", err)
		}
	}
	return nil
}

// load restores the client from its files and the served account log.
func (x *simDevice) load() (*devicelayer.Journal, bool, error) {
	w := x.w
	saved, err := account.DecodeSaved(x.saved)
	if err != nil {
		return nil, false, err
	}
	st := x.stored()
	j, err := devicelayer.LoadJournal(x.files)
	if err != nil {
		return nil, false, err
	}
	l, _, err := devicelayer.AccountLog(w.ctx, x.link, x.account, st, false, j)
	if err != nil {
		return nil, false, err
	}
	d, applied, err := devicelayer.RestoreWithJournal(l, saved, j, x.options(), account.DecodeSaved)
	if err != nil {
		return nil, false, err
	}
	return j, applied, x.engine(d, saved, sync.StoredRequired)
}

func (x *simDevice) engine(d *account.Device, saved *account.Saved, stored sync.StoredState) error {
	e, err := sync.Open(sync.Config{Transport: x.link, Store: x.files, StateKey: simStateKey, Account: d,
		Holder: d.Authority(), Server: origin, Joined: string(saved.Joined), Status: string(saved.Status),
		Now: x.w.now, Stored: stored})
	if err != nil {
		return err
	}
	x.d, x.e = d, e
	return nil
}

// copyOver returns a copy of the device over another server, for an experiment that leaves the device alone.
func (x *simDevice) copyOver(back *memserver.Server) (*simDevice, *harness.Server) {
	srv := harness.New(back)
	y := &simDevice{w: x.w, name: x.name, account: x.account, files: sync.NewMemStore(), saved: x.saved, twin: true}
	for _, name := range []string{sync.StateFile, devicelayer.FileJournal} {
		if raw, err := x.files.Load(name); err == nil {
			_ = y.files.Save(name, raw) // a MemStore takes every name
		}
	}
	y.link = &simLink{Transport: srv.Client(x.name, x.account), x: y}
	y.mark = y.stored()
	return y, srv
}

func (w *sim) now() uint64 { return w.clock }

func (x *simDevice) save() error {
	x.saved = x.d.Saved().Encode()
	return nil
}

// layer is the maintenance of the real clients over this device.
func (x *simDevice) layer() *devicelayer.Session {
	return &devicelayer.Session{Eng: x.e, D: x.d, Conn: x.link, Files: x.files,
		Seal:   func(saved []byte) []byte { return saved },
		SaveAs: func(saved *account.Saved) error { x.saved = saved.Encode(); return nil },
		Writable: func() error {
			if x.d.Forked() {
				return logs.ErrFork
			}
			return nil
		},
		Notice:   func(m string) { x.w.t.Logf("    %s: notice: %s", x.name, m) },
		Describe: error.Error,
		Vaults: func() ([]devicelayer.Vault, error) {
			var out []devicelayer.Vault
			for _, v := range x.vaults {
				out = append(out, devicelayer.Vault{ID: v, Name: x.w.vaultName(v)})
			}
			return out, nil
		},
		Orgs: func() ([]devicelayer.Org, error) {
			g := x.w.org.Genesis
			return []devicelayer.Org{{ID: x.w.org.Org, Name: "family", Genesis: g}}, nil
		},
	}
}

// personal returns the account's personal vault.
func (x *simDevice) personal() logs.ID {
	return simBody[logs.GenesisBody](x.w.past[0].log(logs.KindAccount, x.account)[0]).PersonalVault
}

// checked runs one sync call of the engine: a rejected one leaves the stored state as it was (07 CS-10), an accepted
// one of an honest server stores marks that reach what the server held when the call began.
func (x *simDevice) checked(what string, vault *logs.ID, fn func() error) error {
	before := x.stored()
	held := uint64(0)
	if vault != nil {
		held = uint64(len(x.w.past[0].log(logs.KindVault, *vault)))
	}
	err := fn()
	after := x.stored()
	if err != nil {
		if before != after && !bytes.Equal(before.Encode(), after.Encode()) {
			x.w.t.Fatalf("%s: %s was rejected (%v) and changed the stored state", x.name, what, err)
		}
		x.w.noAlarm(x, what, err)
		return err
	}
	if vault == nil || x.w.lying || x.twin {
		return nil
	}
	if m, ok := vaultMark(after, *vault); held > 0 && (!ok || m.Seq+1 < held) {
		x.w.t.Fatalf("%s: %s succeeded, but the stored mark of the vault log is %d (known %v), the server had %d entries",
			x.name, what, m.Seq, ok, held)
	}
	return nil
}

// syncVault loads the keys of a vault and syncs it, as devicelayer.Session.SyncVault, with the checks of checked.
func (x *simDevice) syncVault(v logs.ID) error {
	if err := x.checked("LoadVaultKeys", &v, func() error {
		_, err := x.e.LoadVaultKeys(x.w.ctx, x.d, v)
		return err
	}); err != nil {
		return err
	}
	return x.checked("SyncVault", &v, func() error {
		_, err := x.e.SyncVault(x.w.ctx, v)
		return err
	})
}

// refresh is the sync of the real clients (cmd/symbolon refresh, internal/vaultapp refresh): account log, identity
// and keyring with the completion of interrupted operations, the personal vault, then every shared vault with what
// removals left open, then the cross-check between own devices. A shared vault that fails does not stop the others;
// its error is returned by vault.
func (x *simDevice) refresh() (map[logs.ID]error, error) {
	w, ctx, l := x.w, x.w.ctx, x.layer()
	if err := x.checked("SyncAccount", nil, func() error { _, err := x.e.SyncAccount(ctx); return err }); err != nil {
		return nil, err
	}
	l.ResumeRevocations(ctx)
	if err := x.e.LoadIdentity(ctx, x.d); err != nil {
		return nil, err
	}
	if err := l.LoadKeyring(ctx); err != nil {
		return nil, err
	}
	if err := l.CompleteRotation(ctx); err != nil {
		return nil, err
	}
	l.ResumeSharing(ctx)
	if err := x.checked("SyncVault personal", nil, func() error {
		_, err := x.e.SyncVault(ctx, l.Personal())
		return err
	}); err != nil {
		return nil, err
	}
	l.ResumePersonalAnchor(ctx)
	if err := l.PinOrgs(ctx); err != nil {
		return nil, err
	}
	l.ResumeOrgAnchors(ctx)
	list, err := x.link.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	failed := map[logs.ID]error{}
	x.vaults, x.waiting, x.stuck = nil, nil, nil
	for _, m := range list {
		if m.ID == l.Personal() {
			continue
		}
		granted, err := l.SyncShared(ctx, m.ID)
		if errors.Is(err, sync.ErrNotAccepted) {
			x.waiting = append(x.waiting, m.ID)
			continue
		}
		if errors.Is(err, logs.ErrAnchorPending) {
			if err = l.AnchorVault(ctx, m.ID); err == nil {
				granted, err = l.SyncShared(ctx, m.ID)
			}
		}
		if errors.Is(err, devicelayer.ErrWaitsForRelease) {
			x.vaults, x.stuck = append(x.vaults, m.ID), append(x.stuck, m.ID)
		}
		if errors.Is(err, logs.ErrStaleIdentity) && w.past[0].now(m.ID, x.account) == logs.RoleRead {
			x.stuck = append(x.stuck, m.ID) // no device of the account can anchor it any more: an admin decides (03 AN-4)
		}
		if err != nil {
			failed[m.ID] = err
			continue
		}
		if !granted {
			continue
		}
		if err := errors.Join(l.AnchorOwed(ctx, m.ID), l.SettleVault(ctx, m.ID)); err != nil {
			failed[m.ID] = err
		}
		x.vaults = append(x.vaults, m.ID)
	}
	for v, err := range failed {
		w.t.Logf("    %s: vault %s: %v", x.name, w.vaultName(v), err)
		w.noAlarm(x, "sync of "+w.vaultName(v), err)
	}
	if err := x.e.CheckGossip(ctx, x.d.AK(), x.d.AKEpoch()); err != nil {
		return failed, fmt.Errorf("gossip (vaults %v, waiting %v): %w", x.vaultNames(x.vaults), x.vaultNames(x.waiting), err)
	}
	if len(x.e.Uncompared()) > 0 {
		w.stats["gossip leaves a waiting vault out"]++
	}
	if _, err := x.e.PublishGossip(ctx, x.d.AK(), x.d.AKEpoch()); err != nil {
		return failed, err
	}
	x.behind = len(failed) > 0
	return failed, x.save()
}

// write writes a revision of an item as the clients do: a lost race is rebased on the synced vault and written once
// more (04 SY-3). fresh syncs the vault before the first try; without it the device writes on the state it has.
func (x *simDevice) write(v logs.ID, item items.ID, title string, fresh bool) error {
	if fresh {
		if err := x.syncVault(v); err != nil {
			return err
		}
	}
	var err error
	for try := range 2 {
		if err = x.tryWrite(v, item, title, try); !errors.Is(err, sync.ErrConflict) {
			return err
		}
		x.w.stats["conflict"]++
		if err := x.layer().SyncVault(x.w.ctx, v); err != nil {
			return err
		}
	}
	return err
}

func (x *simDevice) tryWrite(v logs.ID, item items.ID, title string, try int) error {
	if err := x.layer().PrepareWrite(x.w.ctx, v); err != nil {
		return err
	}
	plain := &items.Plain{Type: items.TypeTombstone}
	if title != "" {
		title = fmt.Sprintf("%s try %d", title, try)
		plain = loginItem(title)
	}
	k := x.e.VaultState(v).NextRevisionKey(item)
	if k.Rev() > 0 {
		cur, err := x.e.Open(v, logs.ID(item))
		if err != nil {
			return err
		}
		if cur.IsTombstone() {
			return errSimGone
		}
	}
	pos, epoch := x.e.Position(v)
	tk, err := x.e.Keys().TK(items.ID(v), epoch)
	if err != nil {
		return err
	}
	s, err := items.Seal(k, tk, x.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, plain)
	if err != nil {
		return err
	}
	step, err := x.e.NextHead(v, x.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return err
	}
	rec := &simWrite{by: x, vault: v, item: item, title: title, log: pos.Seq, epoch: epoch}
	x.w.wrote[s.Triple().Blob] = rec
	if _, err = x.e.WriteHead(x.w.ctx, v, step, []*items.Sealed{s}); err != nil {
		return err
	}
	rec.confirmed = true
	x.w.pending = append(x.w.pending, rec)
	x.w.stats["written"]++
	return nil
}

// errSimGone: the item to change was deleted.
var errSimGone = errors.New("simulation: the item was deleted")

// setRole changes the role of a principal: set-role and the server-side membership. A higher role is set at the
// server before the entry, a lower one after it; an entry that takes the right to write names the last head (04 HD-12).
// The clients write set-role only in fork resolutions; the entry is what those write.
func (x *simDevice) setRole(v, target logs.ID, role logs.Role) error {
	if err := x.e.SyncVaultLog(x.w.ctx, v); err != nil {
		return err
	}
	l := x.e.VaultLog(v)
	last, ok := l.Entry(l.Len() - 1)
	if !ok {
		return sync.ErrNotFound
	}
	id := x.d.Identity() // the checks of the sharing operations of core/sync (writerOf)
	if !x.d.AKCurrent() {
		return account.ErrAKOutdated
	}
	if id == nil {
		return sync.ErrNoKey
	}
	body := logs.VaultSetRoleBody{Principal: target, Role: role}
	if role == logs.RoleRead {
		page, err := x.link.GetHeads(x.w.ctx, v, 0)
		if err != nil {
			return err
		}
		body.Head = harness.EndOf(page.Records, logs.NoHead())
	}
	h, own := last.Hash(), x.d.Log()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: logs.TypeSetRole,
		Body:    body,
		Signers: []logs.Signer{{Account: own.Account(), Ref: own.Head()}}})
	if err != nil {
		return err
	}
	old, _ := l.RoleAt(target, l.Head())
	mirror := func(at uint64) error { return x.link.SetVaultMember(x.w.ctx, v, target, string(role), at) }
	up := simRank(role) > simRank(old)
	x.w.unsettled[[2]logs.ID{v, target}] = true
	if up {
		if err := mirror(last.Seq); err != nil {
			return err
		}
	}
	if err := x.e.AppendVault(x.w.ctx, v, []*logs.Entry{en.Sign(id)}); err != nil {
		return err
	}
	if !up {
		if err := mirror(last.Seq + 1); err != nil {
			return err
		}
	}
	delete(x.w.unsettled, [2]logs.ID{v, target})
	return nil
}

func simRank(r logs.Role) int {
	return slices.Index([]logs.Role{logs.RoleNone, logs.RoleRead, logs.RoleWrite, logs.RoleAdmin}, r)
}

// role is the own account's role in the device's copy of a vault log.
func (x *simDevice) role(v logs.ID) logs.Role {
	l := x.e.VaultLog(v)
	r, _ := l.RoleAt(x.account, l.Head())
	return r
}

func vaultMark(st *sync.ClientState, v logs.ID) (logs.LogRef, bool) {
	for _, h := range st.Logs.Vaults {
		if h.ID == v {
			return h.HWM, true
		}
	}
	return logs.LogRef{}, false
}

func (w *sim) vaultName(v logs.ID) string {
	if i := slices.Index(w.vaults, v); i >= 0 {
		return fmt.Sprintf("V%d", i+1)
	}
	return "P-" + v.String()[:4]
}

func (w *sim) accountName(id logs.ID) string {
	for _, x := range w.devices {
		if x.account == id {
			return x.name[:len(x.name)-2]
		}
	}
	return id.String()[:4]
}

// keyless reports whether the device's copy of a vault log is at an epoch whose key it does not hold: another admin
// rotated the vault between the keys and the heads of its last sync, which then succeeds; the next one brings the key.
func (x *simDevice) keyless(v logs.ID) bool {
	if x.e == nil || x.e.VaultLog(v).Len() == 0 {
		return false
	}
	_, epoch := x.e.Position(v)
	_, err := x.e.Keys().TK(items.ID(v), epoch)
	return err != nil
}

func (x *simDevice) vaultNames(ids []logs.ID) []string {
	var out []string
	for _, v := range ids {
		out = append(out, x.w.vaultName(v))
	}
	return out
}
