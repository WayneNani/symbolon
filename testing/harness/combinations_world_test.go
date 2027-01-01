package harness_test

// The worlds of combinations_test.go: the state a combination describes, brought about by the devices themselves
// (the revocation, the rotation on another device, the fork, the interrupted removal), and the operations as the
// clients run them (internal/vaultapp, cmd/symbolon): sync the vault, complete what is open, act.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// errCut is what a device sees after its connection ended.
var errCut = errors.New("connection lost")

// combSeat is a device that is not running: its record and its files.
type combSeat struct {
	name    string
	account logs.ID
	saved   *account.Saved
	files   *sync.MemStore
}

// combBase is an org of olga with bob, dave, eve and mallory; bob has two devices. Worlds copy it.
type combBase struct {
	clock uint64
	back  *memserver.Server
	org   logs.OrgRef
	seats map[string]combSeat
}

func newCombBase(t *testing.T) *combBase {
	t.Helper()
	f := newFamily(t)
	b := &combBase{clock: f.n.clock, back: f.n.back, org: f.org, seats: map[string]combSeat{}}
	bob := f.join(t, "bob", f.alice, f.alice)
	all := []*device{f.alice, bob, f.join(t, "dave", f.alice, f.alice), f.join(t, "eve", f.alice, f.alice),
		f.join(t, "mallory", f.alice, f.alice), bob.pair("bob-2")}
	for _, x := range all {
		noErr(t, x.sync())
		b.seats[x.name] = combSeat{name: x.name, account: acctOf(x), saved: x.d.Saved(), files: x.store}
	}
	return b
}

func copyFiles(t *testing.T, from *sync.MemStore) *sync.MemStore {
	t.Helper()
	to := sync.NewMemStore()
	names := []string{sync.StateFile, devicelayer.FileOffline, devicelayer.FileOfflineDigest}
	for part := range 64 {
		names = append(names, fmt.Sprintf("%s-%02x", devicelayer.FileOffline, part))
	}
	for _, name := range names {
		b, err := from.Load(name)
		if errors.Is(err, sync.ErrNotFound) {
			continue
		}
		noErr(t, err)
		noErr(t, to.Save(name, b))
	}
	return to
}

// restore rebuilds the account device of a seat from its files (07 CS-13), without an engine.
func (n *net) restore(t *testing.T, s combSeat) *device {
	t.Helper()
	x := &device{n: n, name: s.name, store: copyFiles(t, s.files)}
	raw, err := x.store.Load(sync.StateFile)
	noErr(t, err)
	st, err := sync.OpenState(offlineKey, s.saved.Authority, raw)
	noErr(t, err)
	l, err := st.AccountCopy()
	noErr(t, err)
	x.d, err = account.Restore(l, s.saved, logsOpts(s.name))
	noErr(t, err)
	x.vault, _ = l.PersonalVault()
	return x
}

// start opens an engine for the device over a transport and a store and loads its identity.
func (x *device) start(t *testing.T, tr sync.Transport, store sync.Store) {
	t.Helper()
	e, err := sync.Open(sync.Config{Transport: tr, Store: store, StateKey: offlineKey, Account: x.d,
		Holder: x.d.Authority(), Server: origin, Joined: string(x.d.Joined()), Status: string(x.d.Status()),
		Now: func() uint64 { return x.n.clock }})
	noErr(t, err)
	x.e = e
	if x.d.AKCurrent() { // otherwise the sync of the account log adopts the rotation first (05 §6 step 7)
		noErr(t, e.LoadIdentity(x.n.ctx, x.d))
	}
}

// combWorld is the state of a combination: the server, bob's device as it was last online, and what it is tried on.
type combWorld struct {
	combination
	clock  uint64
	back   *memserver.Server
	bob    combSeat
	admin  combSeat // who looks at the result: the owner's device, or bob's other one
	eve    combSeat
	vault  logs.ID
	reader logs.ID // the principal that is removed or gets another role: dave, or the machine
}

// opened starts a device of the base that is online and in order.
func (b *combBase) opened(t *testing.T, n *net, name string) *device {
	t.Helper()
	x := n.restore(t, b.seats[name])
	x.start(t, x.transport(), x.store)
	_, err := x.e.LoadKeyring(n.ctx, x.d)
	noErr(t, err)
	noErr(t, x.sync())
	return x
}

func (b *combBase) world(t *testing.T, c combination) *combWorld {
	t.Helper()
	n := &net{t: t, ctx: context.Background(), clock: b.clock}
	n.back = b.back.CloneWithClock(func() uint64 { return n.clock })
	n.srv = harness.New(n.back)
	w := &combWorld{combination: c}
	bob2 := b.opened(t, n, "bob-2")
	admin := bob2 // of the vault, besides bob's own device
	if !c.own() {
		admin = b.opened(t, n, "alice")
	}
	until := n.clock + 600

	// The vault, with an item of two revisions, a reader, and somebody whom the interrupted removal removes.
	gone := w.create(t, b, n, admin, bob2, until)

	// Bob's device is online for the last time before what follows.
	x := n.restore(t, b.seats["bob"])
	if c.device == deviceUnconfirmed {
		s := *b.seats["bob"].saved // shared by the worlds
		s.Status, s.Joined = account.StatusUnconfirmed, account.JoinedRecovery
		var err error
		x.d, err = account.Restore(x.d.Log(), &s, logsOpts("bob"))
		noErr(t, err)
	}
	if c.device == deviceUnconfirmed || c.owner == ownerUnknown {
		x.store = sync.NewMemStore() // a device that joined without a handover: no pins (05 SH-11)
	}
	record := devicelayer.NewOfflineCopy(x.store, offlineKey, x.d.Authority())
	x.start(t, record.Transport(x.transport()), record.Store(x.store))
	_, err := x.e.SyncAccount(n.ctx)
	noErr(t, err)
	_, err = x.e.LoadKeyring(n.ctx, x.d)
	noErr(t, err)
	if c.owner == ownerAccepted && !c.own() {
		noErr(t, x.e.PinOrg(n.ctx, b.org))
		x.accepts(admin)
	}
	noErr(t, x.sync())
	if c.owner == ownerAccepted {
		noErr(t, combSync(x, w.vault))
	}
	record.Flush()

	// Another device of bob rotates the account.
	if c.device == deviceBehind || c.device == deviceStale || c.vault == vaultPersonal && c.rotation == rotationPending {
		w.rotateAccount(t, bob2)
	}
	if c.device != deviceBehind && c.device != deviceStale { // it learns of a rotation that is not finished
		_, err := x.e.SyncAccount(n.ctx)
		noErr(t, err)
	}
	// Removals from the vault, with and without the rotate that belongs to them.
	removed := gone
	if c.role == roleRevoked {
		removed = acctOf(x)
	}
	switch {
	case c.vault == vaultPersonal:
	case c.rotation == rotationPending:
		noErr(t, combSync(admin, w.vault))
		en, err := combEntry(admin, w.vault, logs.TypeRevoke, logs.RevokeBody{Principal: removed,
			Head: servedEnd(t, admin.transport(), w.vault)})
		noErr(t, err)
		noErr(t, admin.e.AppendVault(n.ctx, w.vault, []*logs.Entry{en}))
	case c.role == roleRevoked:
		_, err := admin.e.Revoke(n.ctx, admin.d, w.vault, []logs.ID{removed})
		noErr(t, err)
	}
	if c.device == deviceForked { // both devices add a credential; the server shows each only its own
		n.srv.Add(harness.Fork([]string{"bob"}, n.back.Clone()))
		for _, y := range []*device{x, bob2} {
			out, err := y.d.AddCredential([]byte("credential of "+y.name), y.name)
			noErr(t, err)
			noErr(t, y.e.Publish(n.ctx, out))
		}
	}
	record.Flush()
	if c.role == roleExpired {
		n.clock = until
	}
	w.clock, w.back = n.clock, n.back
	w.bob = combSeat{name: "bob", saved: x.d.Saved(), files: x.store}
	w.admin = combSeat{name: admin.name, saved: admin.d.Saved(), files: admin.store}
	w.eve = b.seats["eve"]
	return w
}

// create creates the vault and returns the principal of the interrupted removal.
func (w *combWorld) create(t *testing.T, b *combBase, n *net, olga, bob2 *device, until uint64) logs.ID {
	t.Helper()
	fill := func(x *device) {
		item := logs.NewID()
		writeSecret(t, x, w.vault, item, "WIFI", "old")
		writeSecret(t, x, w.vault, item, "WIFI", "hunter2")
	}
	switch w.combination.vault {
	case vaultPersonal:
		w.vault, w.reader = bob2.vault, b.account("dave")
		fill(bob2)
		return logs.ID{}
	case vaultMachine:
		v, err := bob2.e.CreateVault(n.ctx, bob2.d, logs.VaultSecrets, nil)
		noErr(t, err)
		w.vault = v
		fill(bob2)
		w.reader = enrolMachine(t, n, bob2, v).Identity().ID()
		return enrolMachine(t, n, bob2, v).Identity().ID()
	}
	var org *logs.ID
	if w.combination.vault == vaultOrg {
		org = &b.org.Org
	}
	v, err := olga.e.CreateVault(n.ctx, olga.d, logs.VaultShared, org)
	noErr(t, err)
	w.vault, w.reader = v, b.account("dave")
	fill(olga)
	bob := sync.Share{Account: acctOf(bob2)}
	switch w.role {
	case roleExpired:
		bob.Role, bob.Until = logs.RoleWrite, until
	case roleRevoked:
		bob.Role = logs.RoleWrite
	default:
		bob.Role = logs.Role(w.role)
	}
	shares := []sync.Share{bob, {Account: w.reader, Role: logs.RoleRead}}
	if w.rotation == rotationPending && w.role != roleRevoked {
		shares = append(shares, sync.Share{Account: b.account("mallory"), Role: logs.RoleRead})
	}
	noErr(t, olga.e.Grant(n.ctx, olga.d, v, shares))
	bob2.accepts(olga)
	noErr(t, combSync(bob2, v))
	return b.account("mallory")
}

func (b *combBase) account(name string) logs.ID { return b.seats[name].account }

// rotateAccount rotates bob's account on his other device and re-anchors the vault (05 §6); with a pending rotation the
// device stops before it uploads the personal vault's part (RB-6).
func (w *combWorld) rotateAccount(t *testing.T, x *device) {
	t.Helper()
	ctx := x.n.ctx
	noErr(t, x.e.SyncVaultLog(ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	noErr(t, err)
	if w.combination.vault == vaultPersonal && w.rotation == rotationPending {
		out.Vault = nil
		noErr(t, x.e.Publish(ctx, out))
		return
	}
	noErr(t, x.e.Publish(ctx, out))
	l := x.layer(x.transport())
	l.Vaults = func() ([]devicelayer.Vault, error) {
		if w.combination.vault == vaultPersonal || w.role == roleRead {
			return nil, nil
		}
		return []devicelayer.Vault{{ID: w.vault}}, nil
	}
	noErr(t, l.LoadKeyring(ctx))
	noErr(t, l.Reanchor(ctx))
}

// layer is the maintenance of the real clients over the device.
func (x *device) layer(tr sync.Transport) *devicelayer.Session {
	return &devicelayer.Session{Eng: x.e, D: x.d, Conn: combConn{tr}, Files: x.store,
		Seal:   func(saved []byte) []byte { return saved },
		SaveAs: func(*account.Saved) error { return nil },
		Writable: func() error {
			if x.d.Status() != account.StatusConfirmed {
				return logs.ErrUnconfirmed
			}
			if x.d.Forked() {
				return logs.ErrFork
			}
			if _, offline := tr.(*devicelayer.Replay); offline {
				return devicelayer.ErrOffline
			}
			return nil
		},
		Notice: func(string) {}, Describe: error.Error,
		Vaults: func() ([]devicelayer.Vault, error) { return nil, nil },
		Orgs:   func() ([]devicelayer.Org, error) { return nil, nil },
	}
}

type combConn struct{ sync.Transport }

func (combConn) RevokeAuthority(context.Context, logs.ID) error { return nil }

// combSync loads the keys of a vault and syncs it, as the clients do.
func combSync(x *device, vault logs.ID) error {
	if vault == x.vault {
		if err := x.layer(x.transport()).LoadKeyring(x.n.ctx); err != nil {
			return err
		}
		_, err := x.e.SyncVault(x.n.ctx, vault)
		return err
	}
	granted, err := x.layer(x.transport()).SyncShared(x.n.ctx, vault)
	if err == nil && !granted {
		return errNotGranted
	}
	return err
}

// titlesOf opens the items of a synced vault.
func titlesOf(x *device, vault logs.ID) ([]string, error) {
	var out []string
	for _, tr := range x.e.VaultState(vault).Triples() {
		rev, err := x.e.Open(vault, logs.ID(tr.Item))
		if err != nil {
			return nil, err
		}
		p, err := rev.Plain()
		if err != nil {
			return nil, err
		}
		out = append(out, p.Title)
	}
	return out, nil
}

// combEntry builds the next entry of a vault log as a client does, for the entries no engine call appends alone.
func combEntry(x *device, vault logs.ID, typ string, body any) (*logs.Entry, error) {
	l := x.e.VaultLog(vault)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	d := logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: typ, Body: body, Signers: []logs.Signer{signer(x)}}
	if ref := l.Owner().Org; ref != nil {
		o, err := x.e.SyncOrg(x.n.ctx, ref.Org)
		if err != nil {
			return nil, err
		}
		head := o.Head()
		d.OrgRef = &head
	}
	e, err := logs.NewEntry(d)
	if err != nil {
		return nil, err
	}
	return e.Sign(x.d.Identity()), nil
}

// combRun is one operation of bob's device in a copy of the world.
type combRun struct {
	w     *combWorld
	c     combination
	n     *net
	x     *device
	link  sync.Transport // what the device talks to
	cut   *combCut       // ends the connection in the middle of the operation, or nil
	epoch uint64         // of the vault before the operation
	began bool           // the interrupted run changed the vault with the operation itself
	got   string         // what a read or an export returned
	made  *machine.Machine
}

// try runs the operation of c in a copy of the world and compares the outcome with the spec.
func (w *combWorld) try(t *testing.T, c combination) {
	n := &net{t: t, ctx: context.Background(), clock: w.clock}
	n.back = w.back.CloneWithClock(func() uint64 { return n.clock })
	n.srv = harness.New(n.back)
	r := &combRun{w: w, c: c, n: n, x: n.restore(t, w.bob)}
	if c.device == deviceStale {
		kid := r.x.d.Kid()
		n.srv.Add(harness.Mutation{Name: "withhold the account key", Sel: harness.Sel{Clients: []string{"bob"},
			Op: harness.OpGetEnvelopes}, Edit: func(_ harness.Call, p *harness.Payload) {
			p.Envelopes = slices.DeleteFunc(p.Envelopes, func(e sync.Envelope) bool {
				return bytes.Equal(e.Recipient, kid[:])
			})
		}})
	}
	rules, errs := refused(c)
	name := c.String() + " [" + strings.Join(rules, "; ") + "]"
	writes, calls, stored := n.back.Writes(), len(n.srv.Calls()), r.stored(t)
	r.open(t)
	if c.link == linkBroken {
		r.cut = &combCut{reads: !c.changes()}
		n.srv.Add(harness.Mutation{Name: "cut", Sel: harness.Sel{Clients: []string{"bob"}}, Route: r.route})
		wantAny(t, name+", interrupted", r.do(t), append([]error{errCut}, errs...)...)
		if len(rules) == 0 && !r.cut.done {
			t.Fatalf("%s: not interrupted", name)
		}
		r.cut.done, r.cut = false, nil // the next run of the client, over its files
		r.x = n.restore(t, combSeat{name: "bob", saved: w.bob.saved, files: r.x.store})
		r.open(t)
		r.x.layer(r.link).ResumeSharing(n.ctx)
	}
	err := r.do(t)
	if len(rules) > 0 {
		wantAny(t, name, err, errs...)
	} else {
		noErr(t, err)
	}
	if n := n.back.Writes() - writes; n != 0 && !c.writes() {
		t.Errorf("%s: a device that must not write made %d writes", name, n)
	}
	if c.link == linkOffline {
		if slices.ContainsFunc(n.srv.Calls()[calls:], func(k harness.Call) bool { return k.Client == "bob" }) {
			t.Errorf("%s: the offline device called the server", name)
		}
		if !bytes.Equal(stored, r.stored(t)) {
			t.Errorf("%s: the offline device changed its state", name)
		}
	}
	if err == nil {
		r.checkRead(t)
	}
	if n.back.Writes() != writes { // otherwise the vault is as it was for everybody
		r.effect(t, err)
	}
}

// stored returns the device's stored state without its write counter, which every save moves (07 CS-5).
func (r *combRun) stored(t *testing.T) []byte {
	t.Helper()
	st := *opened(t, r.x, nil)
	st.Counter = 0
	return st.Encode()
}

// open starts the client: from its offline copy, or online with the sync of the account log.
func (r *combRun) open(t *testing.T) {
	t.Helper()
	x := r.x
	if r.c.link == linkOffline {
		replay, err := devicelayer.LoadOffline(x.store, offlineKey, x.d.Authority())
		noErr(t, err)
		r.link = replay
		x.start(t, replay, devicelayer.ReadOnly(x.store))
		_, err = x.e.SyncAccount(r.n.ctx)
		noErr(t, err)
		return
	}
	r.link = x.transport()
	x.start(t, r.link, x.store)
	_, err := x.e.SyncAccount(r.n.ctx)
	switch r.c.device {
	case deviceStale:
		wantAny(t, "account key withheld", err, logs.ErrEnvelope)
	case deviceForked:
		wantAny(t, "forked account log", err, sync.ErrFork)
	default:
		noErr(t, err)
	}
}

// step runs a part of the operation. If it fails, the device's stored state and the server are as they were, unless the
// connection ended in the middle of a change.
func (r *combRun) step(t *testing.T, name string, fn func() error) error {
	t.Helper()
	before, writes := r.stored(t), r.n.back.Writes()
	err := fn()
	if err == nil || r.cut != nil && r.cut.wrote {
		return err
	}
	if !bytes.Equal(before, r.stored(t)) {
		t.Errorf("%s: %s failed (%v) and changed the stored state", r.c, name, err)
	}
	if n := r.n.back.Writes() - writes; n != 0 {
		t.Errorf("%s: %s failed (%v) after %d writes", r.c, name, err, n)
	}
	return err
}

// do runs the operation as the clients do: sync the vault, complete what a removal left open (05 RV-7), act.
func (r *combRun) do(t *testing.T) error {
	t.Helper()
	x, v, l := r.x, r.w.vault, r.x.layer(r.link)
	granted := true
	if err := r.step(t, "the sync", func() (err error) { granted, err = r.sync(); return err }); err != nil {
		return err
	}
	if !granted {
		return errNotGranted
	}
	if _, own := x.e.OwesRotation(v); own && r.c.op == opWrite && r.c.writes() && r.c.link == linkOnline {
		err := r.step(t, "a write before the rotation", func() error { return r.write("EARLY") })
		wantAny(t, r.c.String()+": a write before the rotation (05 RV-7)", err, sync.ErrRotationPending)
	}
	outstanding := false
	err := r.step(t, "the completion", func() error {
		err := l.SettleVault(r.n.ctx, v)
		if outstanding = errors.Is(err, devicelayer.ErrRotationOutstanding); outstanding {
			return nil
		}
		return err
	})
	// The clients report a failure and go on; before a write it is fatal (devicelayer.PrepareWrite).
	if err != nil && r.c.op == opWrite {
		return err
	}
	if want := r.c.rotation == rotationPending && r.c.role != roleAdmin; err == nil && r.c.writes() && outstanding != want {
		t.Errorf("%s: outstanding rotation shown: %v, want %v (03 VL-8)", r.c, outstanding, want)
	}
	if r.began && r.landed() {
		return nil
	}
	if !r.began {
		r.epoch = x.e.VaultLog(v).Epoch()
	}
	earlier := r.cut != nil && r.cut.wrote
	err = r.step(t, r.c.op, func() error { return r.act(t) })
	r.began = r.cut != nil && r.cut.wrote && !earlier
	return err
}

// landed reports whether the interrupted run already changed the vault as intended: the user sees it and does
// not repeat it.
func (r *combRun) landed() bool {
	l := r.x.e.VaultLog(r.w.vault)
	role := func(id logs.ID) logs.Role { r, _ := l.RoleAt(id, l.Head()); return r }
	switch r.c.op {
	case opShare:
		return role(r.w.eve.account) != logs.RoleNone
	case opRevoke:
		return role(r.w.reader) == logs.RoleNone
	case opSetRole:
		return role(r.w.reader) == logs.RoleWrite
	case opRotate:
		return l.Epoch() > r.epoch
	default:
		return false
	}
}

func (r *combRun) sync() (bool, error) {
	x, v, l := r.x, r.w.vault, r.x.layer(r.link)
	if v != x.vault {
		return l.SyncShared(r.n.ctx, v)
	}
	if err := l.LoadKeyring(r.n.ctx); err != nil {
		return false, err
	}
	_, err := x.e.SyncVault(r.n.ctx, v)
	return true, err
}

func (r *combRun) act(t *testing.T) error {
	x, v, ctx := r.x, r.w.vault, r.n.ctx
	switch r.c.op {
	case opRead:
		titles, err := titlesOf(x, v)
		r.got = strings.Join(titles, ",")
		return err
	case opExport:
		return r.export()
	case opWrite:
		return r.write("NEW")
	case opShare:
		return x.e.Grant(ctx, x.d, v, []sync.Share{{Account: r.w.eve.account, Role: logs.RoleRead}})
	case opRevoke:
		_, err := x.layer(r.link).RevokeFrom(ctx, v, []logs.ID{r.w.reader})
		return err
	case opSetRole:
		en, err := combEntry(x, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: r.w.reader, Role: logs.RoleWrite})
		if err != nil {
			return err
		}
		return x.e.AppendVault(ctx, v, []*logs.Entry{en})
	case opRotate:
		return x.e.RotateVault(ctx, x.d, v)
	default:
		return r.approve(t)
	}
}

// write writes a new item as the clients do (internal/vaultapp tryWrite).
func (r *combRun) write(title string) error {
	x, v := r.x, r.w.vault
	pos, epoch := x.e.Position(v)
	tk, err := x.e.Keys().TK(items.ID(v), epoch)
	if err != nil {
		return err
	}
	s, err := items.Seal(x.e.VaultState(v).NextRevisionKey(items.ID(logs.NewID())), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, loginItem(title))
	if err != nil {
		return err
	}
	step, err := x.e.NextHead(v, x.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return err
	}
	_, err = x.e.WriteHead(r.n.ctx, v, step, []*items.Sealed{s})
	return err
}

// export collects every item with its history as `symbolon export` and `symbolon account export` do (05 EX-2).
func (r *combRun) export() error {
	x, v := r.x, r.w.vault
	p, err := x.e.HeldPolicy(v)
	if err != nil {
		return err
	}
	if p != nil && !p.Export {
		return errors.New("the org's policy forbids it")
	}
	out := importer.ExportVault{ID: v[:]}
	for _, tr := range x.e.VaultState(v).Triples() {
		cur, hist, err := x.e.History(r.n.ctx, v, logs.ID(tr.Item), 100)
		if err != nil && !errors.Is(err, sync.ErrMissing) { // a withheld history is named, not fatal
			return err
		}
		for _, rev := range append([]*items.Revision{cur}, hist...) {
			p, err := rev.Plain()
			if err != nil {
				return err
			}
			out.Items = append(out.Items, importer.ExportItem{ID: tr.Item[:], Plain: p})
		}
	}
	doc, _ := importer.ExportCSV([]importer.ExportVault{out})
	r.got = string(doc)
	return nil
}

// approve grants the vault to a new machine (05 §10 step 2).
func (r *combRun) approve(t *testing.T) error {
	x, v, ctx := r.x, r.w.vault, r.n.ctx
	l := x.d.Log()
	m, err := machine.Init(ctx, machine.InitParams{Store: sync.NewMemStore(), Platform: bytes.Repeat([]byte{0x24}, 32),
		Server: origin, Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()),
		Now: func() uint64 { return r.n.clock }, Dial: func(id *machine.Identity) (sync.Transport, error) {
			r.n.back.RegisterMachine(id.ID(), l.Account())
			return r.n.srv.Client("machine", id.ID()), nil
		}})
	noErr(t, err)
	req, err := m.Request("web-02")
	noErr(t, err)
	var tks []crypto.Secret
	for ep := uint64(0); ep <= x.e.VaultLog(v).Epoch(); ep++ {
		tk, err := x.e.Keys().TK(items.ID(v), ep)
		if err != nil {
			return err
		}
		tks = append(tks, tk)
	}
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: x.e.VaultLog(v), Name: "prod", Identity: x.d.Identity(),
		Signer: signer(x), Request: req, Typed: m.Identity().Fingerprint(), TKs: tks, Now: r.n.clock})
	if err != nil {
		return err
	}
	if err := x.e.AppendVault(ctx, v, []*logs.Entry{entry}); err != nil {
		return err
	}
	r.n.back.SetRole(v, m.Identity().ID(), memserver.RoleRead)
	r.made = m
	return m.Accept(g)
}

// checkRead checks what a read or an export returned.
func (r *combRun) checkRead(t *testing.T) {
	t.Helper()
	switch r.c.op {
	case opRead:
		if r.got != "WIFI" {
			t.Errorf("%s: read %q", r.c, r.got)
		}
	case opExport: // offline the older revision is withheld (05 EX-2, 07 CS-19)
		if !strings.Contains(r.got, "hunter2") || strings.Contains(r.got, "old") != (r.c.link != linkOffline) {
			t.Errorf("%s: exported %q", r.c, r.got)
		}
	}
}

// effect looks at the vault through another member (the owner, or another device of the own account) after the server
// changed: the vault stays usable, also after a refused or interrupted operation, and an allowed one had its effect.
func (r *combRun) effect(t *testing.T, failed error) {
	t.Helper()
	c, v := r.c, r.w.vault
	y := r.member(t, r.w.admin)
	noErr(t, combSync(y, v))
	titles, err := titlesOf(y, v)
	noErr(t, err)
	l := y.e.VaultLog(v)
	if slices.Contains(titles, "NEW") != (failed == nil && c.op == opWrite) || slices.Contains(titles, "EARLY") {
		t.Errorf("%s: the vault holds %v", c, titles)
	}
	if failed != nil {
		return
	}
	if c.role == roleAdmin && c.writes() && l.RotationPending() {
		t.Errorf("%s: the admin's client left the rotation open (05 RV-7)", c)
	}
	role := func(id logs.ID) logs.Role { r, _ := l.RoleAt(id, l.Head()); return r }
	epoch := r.epoch
	switch c.op {
	case opWrite: // under the newest key (03 VL-8)
		for _, tr := range y.e.VaultState(v).Triples() {
			rev, err := y.e.Open(v, logs.ID(tr.Item))
			noErr(t, err)
			if p, err := rev.Plain(); err != nil || p.Title == "NEW" && rev.Header.Epoch != l.Epoch() {
				t.Errorf("%s: written under epoch %d of %d (%v)", c, rev.Header.Epoch, l.Epoch(), err)
			}
		}
	case opShare:
		eve := r.member(t, r.w.eve)
		eve.accepts(y)
		mustRead(t, eve, v, 1)
	case opRevoke:
		epoch++
		if role(r.w.reader) != logs.RoleNone {
			t.Errorf("%s: still a principal", c)
		}
	case opSetRole:
		if role(r.w.reader) != logs.RoleWrite {
			t.Errorf("%s: the role is %q", c, role(r.w.reader))
		}
	case opRotate:
		epoch++
	case opApprove:
		_, err := r.made.Secrets(r.n.ctx, r.n.srv.Client("machine", r.made.Identity().ID()), "prod")
		noErr(t, err)
	}
	if c.changes() && l.Epoch() != epoch {
		t.Errorf("%s: the vault is at epoch %d, want %d", c, l.Epoch(), epoch)
	}
}

// member starts the device of another member as it was when the world was made.
func (r *combRun) member(t *testing.T, seat combSeat) *device {
	t.Helper()
	y := r.n.restore(t, seat)
	y.start(t, y.transport(), y.store)
	_, err := y.e.SyncAccount(r.n.ctx)
	noErr(t, err)
	return y
}

// combCut ends the connection of bob's device: after the first object of a change that reached the server, or after the
// first answer of a read.
type combCut struct {
	reads, wrote, done bool
}

func (r *combRun) route(c harness.Call, account logs.ID) sync.Transport {
	k := r.cut
	if k == nil {
		return r.n.back.Session(account)
	}
	if k.done {
		return cutOff{}
	}
	switch c.Op {
	case harness.OpAppendLog, harness.OpPutBlobs, harness.OpPutHead:
		k.wrote, k.done = true, true
	default:
		k.done = k.reads
	}
	return r.n.back.Session(account)
}

// cutOff is a server that cannot be reached.
type cutOff struct{ sync.Transport }

func (cutOff) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, errCut }
func (cutOff) AppendLog(context.Context, logs.LogID, sync.Append) error     { return errCut }
func (cutOff) GetHeads(context.Context, logs.ID, uint64) (sync.HeadPage, error) {
	return sync.HeadPage{}, errCut
}
func (cutOff) PutHead(context.Context, logs.ID, sync.HeadAppend) error                { return errCut }
func (cutOff) PutBlobs(context.Context, logs.ID, ...sync.BlobData) error              { return errCut }
func (cutOff) PutEnvelope(context.Context, sync.Envelope) (uint64, error)             { return 0, errCut }
func (cutOff) SetVaultMember(context.Context, logs.ID, logs.ID, string, uint64) error { return errCut }
func (cutOff) GetBlobs(context.Context, logs.ID, []sync.BlobRef) ([]sync.BlobData, error) {
	return nil, errCut
}
func (cutOff) GetEnvelopes(context.Context, []byte, uint64) ([]sync.Envelope, error) {
	return nil, errCut
}
func (cutOff) GetVaultEnvelopes(context.Context, logs.ID, uint64) ([]sync.Envelope, error) {
	return nil, errCut
}
func (cutOff) PutVaultEnvelope(context.Context, logs.ID, logs.ID, uint64, []byte) (uint64, error) {
	return 0, errCut
}
func (cutOff) PutMachineEnvelope(context.Context, logs.ID, logs.ID, uint64, []byte) (uint64, error) {
	return 0, errCut
}
