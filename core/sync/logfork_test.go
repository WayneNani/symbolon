package sync_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// routed is a Transport whose server can be swapped: a server restored from a backup, or one that shows another
// branch.
type routed struct{ sync.Transport }

// route lets the device talk to the world's server through a swappable transport (a restart).
func (x *dev) route() {
	x.tr = &routed{Transport: x.tr}
	x.reopen()
}

// restore makes every device talk to s (the server restored from a backup).
func (w *world) restore(s *memserver.Server, devs ...*dev) {
	w.srv = s
	for _, x := range devs {
		x.tr.(*routed).Transport = s.Session(acct(x))
	}
}

func yesFork(sync.LogFork) bool { return true }

// wantStopped expects a log that a fork or rollback stops (03 FR-6).
func wantStopped(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, sync.ErrFork) {
		return
	}
	want(t, err, sync.ErrRollback)
}

func noFork(sync.LogFork) bool { return false }

func vaultID(v logs.ID) logs.LogID { return logs.LogID{Kind: logs.KindVault, ID: v} }

func orgID(o logs.ID) logs.LogID { return logs.LogID{Kind: logs.KindOrg, ID: o} }

// vaultForkFam: alice shares a vault with bob (admin), carol (write) and dave (read). The server keeps a backup; on
// branch A alice revokes carol (revoke, rotate), which dave sees; then the backup is restored and bob rotates the
// vault on branch B at the same position. Alice and dave stop using the vault (03 FR-6).
func vaultForkFam(t *testing.T) (f *fam, b, c, d *dev, v logs.ID) {
	t.Helper()
	f = newFam(t)
	a := f.a
	b, c, d = f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	v = a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleWrite, c)
	a.grant(t, v, logs.RoleRead, d)
	for _, x := range []*dev{b, c, d} {
		x.mustRead(t, v, 1)
	}
	for _, x := range []*dev{a, b, c, d} {
		x.route()
	}
	a.mustRead(t, v, 1)
	snap := f.w.srv.Clone()
	_, err := a.e.Revoke(f.w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	d.mustRead(t, v, 1)
	f.w.restore(snap, a, b, c, d)
	b.mustRead(t, v, 1)
	ok(t, b.e.RotateVault(f.w.ctx, b.d, v))
	return f, b, c, d, v
}

// TestVaultLogFork (03 FR-6…FR-8, 05 §5.1): the members on the abandoned branch stop, see the fork, refuse to
// switch while the server's branch has no resolution; alice resolves (carrying carol's removal over and rotating),
// dave accepts after his user agrees, bob continues, carol loses the vault.
func TestVaultLogFork(t *testing.T) {
	f, b, c, d, v := vaultForkFam(t)
	a, ctx := f.a, f.w.ctx
	id := vaultID(v)
	before := a.e.State()
	_, err := a.read(v)
	wantStopped(t, err)
	if before.Counter != a.e.State().Counter {
		t.Fatal("a stopped log changed the state")
	}
	_, err = d.read(v)
	wantStopped(t, err)

	fk, err := a.e.LogForkOf(ctx, id)
	ok(t, err)
	if fk.Log != id || fk.Own.Type != logs.TypeRevoke || fk.Served.Type != logs.TypeRotate || len(fk.Reduced) != 1 ||
		fk.Reduced[0] != acct(c) || len(fk.Carry.Roles) != 1 || fk.Carry.Roles[0].Role != "" || fk.OwnHead == fk.ServedHead ||
		!fk.Resolvable || fk.Resolution != nil || fk.Quorum != 1 {
		t.Fatalf("fork %+v", fk)
	}
	if df, err := d.e.LogForkOf(ctx, id); err != nil || df.Resolvable {
		t.Fatalf("a reader resolves: %v", err)
	}
	want(t, d.e.AcceptLogResolution(ctx, id, yesFork), logs.ErrFork)
	want(t, a.e.AcceptLogResolution(ctx, id, noFork), sync.ErrDeclined)
	_, err = a.e.ResolveLogFork(ctx, a.d, id, noFork)
	want(t, err, sync.ErrDeclined)
	_, err = b.e.ResolveLogFork(ctx, b.d, id, yesFork) // bob's copy is the served branch
	want(t, err, sync.ErrInvalid)
	// dave (read) may not resolve: refused before his user is asked.
	_, err = d.e.ResolveLogFork(ctx, d.d, id, func(sync.LogFork) bool {
		t.Fatal("a resolution the account may not sign was offered")
		return false
	})
	want(t, err, logs.ErrFork)
	// A device of another account than the engine's: its entries do not validate, nothing is uploaded.
	writes := f.w.srv.Writes()
	_, err = a.e.ResolveLogFork(ctx, b.d, id, yesFork)
	want(t, err, logs.ErrUnauthorised)
	if f.w.srv.Writes() != writes {
		t.Fatal("entries that do not validate were uploaded")
	}

	q, err := a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	if _, err := a.e.Keys().TK(items.ID(v), a.e.VaultLog(v).LastEpoch()); err != nil {
		t.Fatalf("the resolver lacks the new TK: %v", err)
	}
	a.mustRead(t, v, 1)
	a.writeIn(v, logs.NewID(), login("after"))
	b.mustRead(t, v, 2)
	_, err = c.read(v)
	if err == nil {
		t.Fatal("carol reads after the carry-over")
	}
	sw := a.e.State().Switches
	if len(sw) != 1 || sw[0].Log == nil || *sw[0].Log != id {
		t.Fatalf("switch %+v", sw)
	}

	var shown sync.LogFork
	want(t, d.e.AcceptLogResolution(ctx, id, func(f sync.LogFork) bool { shown = f; return false }), sync.ErrDeclined)
	if shown.Seq != fk.Seq || shown.Own.Hash() != fk.Own.Hash() || shown.Resolution == nil ||
		shown.Resolution.Type != logs.TypeResolveFork {
		t.Fatalf("dave was shown %+v", shown)
	}
	epoch := d.e.VaultLog(v).LastEpoch()
	other := sync.HeadRef{Vault: lastVault, Seq: 1}
	d.resealState(func(st *sync.ClientState) { st.Written = []sync.HeadRef{{Vault: v, Seq: 9}, other} })
	ok(t, d.e.AcceptLogResolution(ctx, id, yesFork))
	st := d.e.State()
	if !slices.Equal(st.Written, []sync.HeadRef{other}) { // signed on the abandoned branch (07 CS-13b)
		t.Fatalf("own heads %v", st.Written)
	}
	mark := st.Logs.Vaults[slices.IndexFunc(st.Logs.Vaults, func(h sync.LogHWM) bool { return h.ID == v })].HWM
	if d.e.VaultLog(v).Head() != mark {
		t.Fatal("the in-memory copy is not the accepted branch")
	}
	if i := slices.IndexFunc(st.Copies, func(c sync.LogCopy) bool { return c.Log == id }); i < 0 {
		t.Fatal("no copy of the accepted branch")
	}
	if slices.ContainsFunc(st.Heads, func(h sync.HeadState) bool { return h.Vault == v }) {
		t.Fatal("head state kept after the switch (FR-10)")
	}
	if _, err := d.e.Keys().TK(items.ID(v), epoch); !errors.Is(err, sync.ErrNoKey) {
		t.Fatal("keys of the abandoned branch kept")
	}
	d.mustRead(t, v, 2)
	_, err = d.e.LogForkOf(ctx, id)
	want(t, err, sync.ErrInvalid)
	d.reopen()
	d.mustRead(t, v, 2)
}

// TestVaultLogForkRefused (FR-8): resolutions the abandoned branch must refuse, and failures that leave the state
// unchanged.
func TestVaultLogForkRefused(t *testing.T) {
	f, b, c, d, v := vaultForkFam(t)
	a, ctx := f.a, f.w.ctx
	id := vaultID(v)
	fk, err := a.e.LogForkOf(ctx, id)
	ok(t, err)
	// bob (admin on both branches) appends a resolve-fork without carrying carol's removal over and rotates: the
	// members of A refuse it (iv), and alice cannot resolve on top of it (no second resolution of the same entry is
	// needed: hers would be refused as well since the first one already decides).
	_, err = b.read(v)
	ok(t, err)
	en := resolveEntry(t, b, v, fk.Own.Ref())
	b.forges(t, v, en)
	ok(t, b.e.RotateVault(ctx, b.d, v))
	want(t, d.e.AcceptLogResolution(ctx, id, yesFork), logs.ErrFork)
	// Without a copy of the log: ErrNoCopy.
	_, err = c.e.LogForkOf(ctx, vaultID(logs.NewID()))
	want(t, err, sync.ErrNoCopy)
	// A failing transport.
	a.withFaults(failOn("GetLog", v))
	_, err = a.e.LogForkOf(ctx, id)
	want(t, err, errBoom)
	_, err = a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	want(t, err, errBoom)
	want(t, a.e.AcceptLogResolution(ctx, id, yesFork), errBoom)
	// A device without its identity, an unconfirmed device.
	a.reopen()
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	_, err = a.e.ResolveLogFork(ctx, noID, id, yesFork)
	want(t, err, sync.ErrNoKey)
}

// resolveEntry builds a vault-log resolve-fork signed by x on its synced copy.
func resolveEntry(t *testing.T, x *dev, v logs.ID, abandoned logs.LogRef) *logs.Entry {
	t.Helper()
	l := x.e.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: vaultID(v), Seq: l.Len(), Prev: &h, Type: logs.TypeResolveFork,
		Body: logs.VaultResolveForkBody{Abandoned: abandoned, Head: x.lastHead(v)}, Signers: []logs.Signer{{Account: acct(x), Ref: x.d.Log().Head()}}})
	ok(t, err)
	return en.Sign(x.d.Identity())
}

// firstSaveFails is a Store whose first Save fails.
type firstSaveFails struct {
	sync.Store
	failed bool
}

func (s *firstSaveFails) Save(name string, b []byte) error {
	if !s.failed {
		s.failed = true
		return errBoom
	}
	return s.Store.Save(name, b)
}

// TestVaultLogForkUpload: a resolution whose upload fails leaves the resolver on its branch; it can resolve again.
func TestVaultLogForkUpload(t *testing.T) {
	f, _, _, _, v := vaultForkFam(t)
	a, ctx := f.a, f.w.ctx
	id := vaultID(v)
	// The follow-ups cannot be staged: nothing is uploaded.
	e, err := a.open(func(c *sync.Config) { c.Store = &firstSaveFails{Store: a.store} })
	ok(t, err)
	_, err = e.ResolveLogFork(ctx, a.d, id, yesFork)
	want(t, err, errBoom)
	// An envelope that cannot be delivered stays a follow-up of the rotate, and carol's membership one too.
	a.withFaults(failOn("PutVaultEnvelope"))
	_, err = a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	want(t, err, errBoom)
	var envs, members int
	for _, f := range a.e.Outbox() {
		switch f.Kind {
		case sync.FollowEnvelope:
			envs++
			if f.Entry.Seq == 0 {
				t.Fatal("envelope follow-up without its rotate")
			}
		case sync.FollowVaultMirror:
			members++
		}
	}
	if envs == 0 || members != 1 {
		t.Fatalf("outbox: %d envelopes, %d memberships", envs, members)
	}
	a.reopen()
	for _, op := range []string{"PutEnvelope", "AppendLog"} {
		a.withFaults(failOn(op))
		before := a.e.State()
		_, err := a.e.ResolveLogFork(ctx, a.d, id, yesFork)
		want(t, err, errBoom)
		if before.Logs.Vaults[0] != a.e.State().Logs.Vaults[0] {
			t.Fatalf("%s: mark moved", op)
		}
	}
}

// TestOrgLogFork (FR-6…FR-8, OL-8): on branch A alice removes carol; on the restored server bob (admin) adds eve.
// Alice resolves at threshold 1: the resolve-fork in the quorum format and the carried-over removal; bob sees it.
func TestOrgLogFork(t *testing.T) {
	f := newFam(t)
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	b, c := f.join(t, "bob"), f.join(t, "carol")
	eve := f.w.create("eve")
	_, err := a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgAdmin)
	ok(t, err)
	for _, x := range []*dev{a, b, c, eve} {
		x.route()
	}
	_, err = b.e.SyncOrg(ctx, org)
	ok(t, err)
	snap := f.w.srv.Clone()
	_, err = a.e.RemoveMember(ctx, a.d, org, acct(c))
	ok(t, err)
	f.w.restore(snap, a, b, c, eve)
	inv, err := b.e.Invite(ctx, org)
	ok(t, err)
	ok(t, eve.e.JoinOrg(ctx, inv))
	ok(t, b.e.AddMember(ctx, b.d, org, acct(eve)))

	_, err = a.e.SyncOrg(ctx, org)
	wantStopped(t, err)
	// without an account switch there is no own suffix to drop: the stopped log is fetched once, not advanced again
	fetches := 0
	a.withFaults(func(op string, id logs.ID) error {
		if op == "GetLog" && id == org {
			fetches++
			if fetches > 1 {
				return errBoom
			}
		}
		return nil
	})
	_, err = a.e.SyncOrg(ctx, org)
	wantStopped(t, err)
	a.withFaults(nil)
	id := orgID(org)
	fk, err := a.e.LogForkOf(ctx, id)
	ok(t, err)
	if fk.Own.Type != logs.TypeRemoveMember || fk.Served.Type != logs.TypeAddMember || len(fk.Carry.Roles) != 1 {
		t.Fatalf("fork %+v", fk)
	}
	_, err = a.e.ResolveLogFork(ctx, a.d, id, noFork)
	want(t, err, sync.ErrDeclined)
	// A resolution that the server acknowledges and drops does not move the mark (04 SY-9).
	before := a.e.State().Logs.Orgs[0]
	dr := a.withDrops()
	dr.drop = dropsOp("AppendLog")
	_, err = a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	notStored(t, "org log", err)
	if a.e.State().Logs.Orgs[0] != before {
		t.Fatal("mark moved")
	}
	dr.drop = nil
	q, err := a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	o, err := b.e.SyncOrg(ctx, org)
	ok(t, err)
	if r, _ := o.RoleAt(acct(c), o.Head()); r != logs.OrgNone {
		t.Fatal("carol is still a member")
	}
	if r, _ := o.RoleAt(acct(eve), o.Head()); r != logs.OrgMember {
		t.Fatal("eve is not a member")
	}
	_, err = a.e.SyncOrg(ctx, org)
	ok(t, err)
	// An unpinned org cannot be compared.
	_, err = eve.e.LogForkOf(ctx, orgID(logs.NewID()))
	want(t, err, sync.ErrNoCopy)
}

// TestOrgLogForkQuorum (FR-7 above threshold 1): the resolve-fork becomes a relay proposal; bob approves it and
// carries carol's removal over; alice's device accepts the complete resolution.
func TestOrgLogForkQuorum(t *testing.T) {
	f := newFam(t)
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	b, c := f.join(t, "bob"), f.join(t, "carol")
	_, err := a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgAdmin)
	ok(t, err)
	_, err = a.e.SetThreshold(ctx, a.d, org, 2)
	ok(t, err)
	for _, x := range []*dev{a, b, c} {
		x.route()
	}
	_, err = b.e.SyncOrg(ctx, org)
	ok(t, err)
	snap := f.w.srv.Clone()
	_, err = a.e.RemoveMember(ctx, a.d, org, acct(c))
	ok(t, err)
	f.w.restore(snap, a, b, c)
	ok(t, b.e.AnchorOrg(ctx, b.d, org)) // branch B: any entry at the same position
	id := orgID(org)
	q, err := a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	ok(t, err)
	if q.Appended || q.Threshold != 2 {
		t.Fatalf("outcome %+v", q)
	}
	q, err = b.e.Approve(ctx, b.d, org, q.Proposal)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("approval %+v", q)
	}
	want(t, a.e.AcceptLogResolution(ctx, id, yesFork), logs.ErrFork) // carol not carried over yet
	_, err = b.e.RemoveMember(ctx, b.d, org, acct(c))
	ok(t, err)
	ok(t, a.e.AcceptLogResolution(ctx, id, yesFork))
	_, err = a.e.SyncOrg(ctx, org)
	ok(t, err)
}

// accountForkWithAnchor: laptop x and phone y of one account. The server keeps a backup; on the phone's branch A the
// phone removes the laptop's recovery code and rotates, which re-anchors the personal vault (05 §6) and the shared
// vault v the account administers. Then the backup is restored, the laptop adds a credential at the same position
// and resolves the account fork with another code, carrying the removal over (05 §5).
func accountForkWithAnchor(t *testing.T) (w *world, x, y *dev, v logs.ID) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	v = x.sharedVault(t)
	org, err := x.e.CreateOrg(w.ctx, x.d)
	ok(t, err)
	y = x.pair("phone")
	y.mustRead(t, v, 1)
	x.route()
	y.route()
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	ok(t, y.e.LoadIdentity(w.ctx, y.d))
	y.mustRead(t, v, 1)
	snap := w.srv.Clone()
	var rc logs.ID
	for _, au := range y.d.Log().Authorities() {
		if au.Kind == logs.AuthorityRecovery {
			rc = au.ID
		}
	}
	out, err = y.d.RemoveAndRotate(logs.ReasonRemoval, y.e.VaultLog(y.vault), rc)
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, out))
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	ok(t, y.e.RotateVault(w.ctx, y.d, v))
	ok(t, y.e.AnchorOrg(w.ctx, y.d, org.Org))
	y.mustRead(t, v, 1)
	y.writeIn(v, logs.NewID(), login("on A")) // a head at a position of the abandoned branch (FR-10)
	branchA := y.d.Log().Entries()
	w.restore(snap, x, y)
	out, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	f := len(branchA) - 2 // the phone's removal and rotate are A's last two entries
	envs := account.Envelopes{}
	for _, au := range x.d.Log().Authorities() {
		kid := au.Kid()
		got, err := x.tr.GetEnvelopes(w.ctx, kid[:], 0)
		ok(t, err)
		for _, env := range got {
			en, _ := x.d.Log().Entry(*env.LogSeq)
			envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
		}
	}
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	out, err = x.d.ResolveFork(account.ResolveParams{Keep: x.d.Log().Entries(), Abandon: branchA[f].Ref(),
		Code: codes[3], Envelopes: envs, Abandoned: branchA, Personal: x.e.VaultLog(x.vault)})
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	ok(t, x.e.RotateVault(w.ctx, x.d, v))
	ok(t, x.e.AnchorOrg(w.ctx, x.d, org.Org))
	x.mustRead(t, v, 1)
	x.writeIn(v, logs.NewID(), login("anchor")) // a head by the new identity anchors the earlier ones (AN-2)
	return w, x, y, v
}

// TestOwnSuffixAfterSwitch (03 FR-9, FR-10, OI-65): after the phone accepts the account resolution, the syncs of
// the personal vault and of the shared vault drop the phone's re-anchorings of the abandoned branch, and the phone
// continues on the accepted branch.
func TestOwnSuffixAfterSwitch(t *testing.T) {
	w, x, y, v := accountForkWithAnchor(t)
	_, err := y.e.SyncVault(w.ctx, v)
	wantStopped(t, err) // the account log comes first
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	if slices.ContainsFunc(y.e.State().Heads, func(h sync.HeadState) bool { return h.Vault == v }) {
		t.Fatal("head state of the abandoned branch kept (FR-10)")
	}
	_, err = y.e.LoadKeyring(w.ctx, y.d) // syncs the personal vault log: the drop, then the served log
	ok(t, err)
	pv := x.e.VaultLog(x.vault)
	last, _ := pv.Entry(pv.Len() - 1)
	if st := y.e.State(); !slices.Contains(st.Logs.Vaults, sync.LogHWM{ID: y.vault, HWM: last.Ref()}) {
		t.Fatal("the personal vault was not validated after the drop")
	}
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	y.mustRead(t, v, 2)
	org := y.e.State().Orgs[0].Org.Org
	_, err = y.e.SyncOrg(w.ctx, org)
	ok(t, err)
	drops := y.e.Dropped()
	if len(drops) != 3 || drops[0].Log != vaultID(y.vault) || drops[1].Log != vaultID(v) || drops[1].Entries != 1 ||
		drops[2].Log != orgID(org) {
		t.Fatalf("drops %+v", drops)
	}
	y.writeIn(v, logs.NewID(), login("after"))
	x.mustRead(t, v, 3)
	y.reopen()
	y.mustRead(t, v, 3)
}

// TestOwnSuffixFetch (FR-9): a failure to fetch the log once more for the comparison is returned.
func TestOwnSuffixFetch(t *testing.T) {
	w, _, y, v := accountForkWithAnchor(t)
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	y.withFaults(failNth("GetLog", 2))
	_, err = y.e.SyncVault(w.ctx, v)
	want(t, err, errBoom)
	y.withFaults(failNth("GetLog", 2))
	_, err = y.e.SyncOrg(w.ctx, y.e.State().Orgs[0].Org.Org)
	want(t, err, errBoom)
}

// failNthOf fails the n-th call of op for the log or vault id.
func failNthOf(op string, id logs.ID, n int) func(string, logs.ID) error {
	calls := 0
	return func(o string, x logs.ID) error {
		if o != op || x != id {
			return nil
		}
		calls++
		if calls == n {
			return errBoom
		}
		return nil
	}
}

// TestOwnSuffixFetches (FR-9): the fetch after the drop is the third of the shared vault in that sync (advance,
// comparison, advance again), and its failure is returned; afterwards a sync of the same vault (a log the served
// log no longer stops) fetches it only once, also while the account switch is recorded; an org log that the served
// log stops without an own suffix to drop is fetched only once as well.
func TestOwnSuffixFetches(t *testing.T) {
	w, _, y, v := accountForkWithAnchor(t)
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	y.withFaults(failNthOf("GetLog", v, 3))
	_, err = y.e.SyncVault(w.ctx, v)
	want(t, err, errBoom)
	y.withFaults(nil)
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	y.mustRead(t, v, 2)
	if len(y.e.State().Switches) == 0 {
		t.Fatal("the account switch is no longer recorded")
	}
	fetches, fail := 0, 0
	y.withFaults(func(op string, id logs.ID) error {
		if op == "GetLog" && id == v {
			fetches++
			if fetches == fail {
				return errBoom
			}
		}
		return nil
	})
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.LoadVaultKeys(w.ctx, y.d, v)
	ok(t, err)
	fetches, fail = 0, 2
	_, err = y.e.SyncVault(w.ctx, v)
	ok(t, err)
	if fetches != 1 {
		t.Fatalf("%d fetches of the vault log", fetches)
	}
}

// forkBase: alice shares a vault with bob, carol and dave at the given roles; all route through a swappable
// transport; it returns the fam, the members, the vault and the server's backup.
func forkBase(t *testing.T, roles ...logs.Role) (f *fam, ms []*dev, v logs.ID, snap *memserver.Server) {
	t.Helper()
	f = newFam(t)
	ms = []*dev{f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")}
	v = f.a.sharedVault(t)
	for i, r := range roles {
		f.a.grant(t, v, r, ms[i])
	}
	for _, x := range append([]*dev{f.a}, ms...) {
		x.route()
	}
	for _, x := range append([]*dev{f.a}, ms[:len(roles)]...) {
		_, err := x.read(v)
		ok(t, err)
	}
	return f, ms, v, f.w.srv.Clone()
}

// appendVault appends one entry built on x's synced copy of v.
func appendVault(t *testing.T, x *dev, v logs.ID, typ string, body any) {
	t.Helper()
	_, err := x.read(v)
	ok(t, err)
	l := x.e.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: vaultID(v), Seq: l.Len(), Prev: &h, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: acct(x), Ref: x.d.Log().Head()}}})
	ok(t, err)
	ok(t, x.e.AppendVault(x.w.ctx, v, []*logs.Entry{en.Sign(x.d.Identity())}))
}

// TestVaultLogForkCarryRole (FR-7, FR-8): a role A lowered is carried over with a set-role; a resolution on which
// an account A lowered signed after the fork point is refused before anything is uploaded; a resolver that is no
// longer an admin on the kept branch cannot append.
func TestVaultLogForkCarryRole(t *testing.T) {
	f, ms, v, snap := forkBase(t, logs.RoleAdmin, logs.RoleAdmin, logs.RoleRead)
	a, b, c := f.a, ms[0], ms[1]
	ctx, id := f.w.ctx, vaultID(v)
	all := append([]*dev{a}, ms...)
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(c), Role: logs.RoleWrite})
	f.w.restore(snap, all...)
	ok(t, b.e.RotateVault(ctx, b.d, v))
	_, err := a.e.ResolveLogFork(ctx, a.d, id, func(fk sync.LogFork) bool {
		return len(fk.Carry.Roles) == 1 && fk.Carry.Roles[0].Role == string(logs.RoleWrite)
	})
	ok(t, err)
	if r, _ := b.e.VaultLog(v).RoleAt(acct(c), b.e.VaultLog(v).Head()); r != logs.RoleAdmin {
		t.Fatal("bob's stale copy")
	}
	b.mustRead(t, v, 1)
	if r, _ := b.e.VaultLog(v).RoleAt(acct(c), b.e.VaultLog(v).Head()); r != logs.RoleWrite {
		t.Fatalf("carol is %s", r)
	}

	// A lowers bob, who rotates on B: alice's own check refuses (iii).
	f, ms, v, snap = forkBase(t, logs.RoleAdmin, logs.RoleRead)
	a, b = f.a, ms[0]
	all = append([]*dev{a}, ms...)
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleWrite})
	f.w.restore(snap, all...)
	ok(t, b.e.RotateVault(f.w.ctx, b.d, v))
	_, err = a.e.ResolveLogFork(f.w.ctx, a.d, vaultID(v), yesFork)
	want(t, err, logs.ErrFork)

	// On B bob lowered alice: her resolve-fork would not append; she is refused before she is asked (FR-8).
	f, ms, v, snap = forkBase(t, logs.RoleAdmin, logs.RoleRead)
	a, b = f.a, ms[0]
	all = append([]*dev{a}, ms...)
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(ms[1]), Role: logs.RoleWrite})
	f.w.restore(snap, all...)
	appendVault(t, b, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(a), Role: logs.RoleWrite})
	_, err = a.e.ResolveLogFork(f.w.ctx, a.d, vaultID(v), func(sync.LogFork) bool {
		t.Fatal("asked before the authorisation was checked")
		return false
	})
	want(t, err, logs.ErrFork)
	// A served log that does not validate is refused before anything is shown.
	broken := func(l logs.LogID) *rewriter {
		return &rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
			if id != l {
				return out
			}
			return append(out, out[len(out)-1])
		}}
	}
	a.withRewriter(broken(vaultID(v)))
	_, err = a.e.LogForkOf(f.w.ctx, vaultID(v))
	want(t, err, logs.ErrChain)
	// A served vault log with another genesis cannot be compared with the copy.
	a.withRewriter(&rewriter{log: func(l logs.LogID, out [][]byte) [][]byte {
		if l != vaultID(v) {
			return out
		}
		g, err := logs.NewEntry(logs.Draft{Log: l, Type: logs.TypeGenesis, Body: logs.VaultGenesisBody{Vault: v,
			Owner: logs.Owner{Account: &logs.AccountRef{Account: acct(b), Genesis: b.d.Log().GenesisKid()}},
			Kind:  logs.VaultShared, TKCommit: logs.Hash{1}}, Signers: []logs.Signer{{Account: acct(b),
			Ref: b.d.Log().Head()}}})
		ok(t, err)
		return [][]byte{g.Sign(b.d.Identity()).Encode()}
	}})
	_, err = a.e.LogForkOf(f.w.ctx, vaultID(v))
	want(t, err, sync.ErrNoCopy, logs.ErrFork)
}

// TestOrgLogForkRefused (FR-7, FR-8 for org logs): a resolver whom B lowered cannot append; a B on which a member
// A lowered signed is refused by the resolver's own check (carry-over with set-role); a served org log with another
// genesis is a key change; a failed upload switches nothing.
func TestOrgLogForkRefused(t *testing.T) {
	setup := func(t *testing.T, prep func(f *fam, b *dev)) (*fam, *dev, *dev, *memserver.Server) {
		f := newFam(t)
		b, c := f.join(t, "bob"), f.join(t, "carol")
		prep(f, b)
		for _, x := range []*dev{f.a, b, c} {
			x.route()
		}
		_, err := b.e.SyncOrg(f.w.ctx, f.org.Org)
		ok(t, err)
		return f, b, c, f.w.srv.Clone()
	}
	admin := func(r logs.OrgRole) func(f *fam, b *dev) {
		return func(f *fam, b *dev) {
			_, err := f.a.e.SetOrgRole(f.w.ctx, f.a.d, f.org.Org, acct(b), r)
			ok(t, err)
		}
	}
	// B: bob (owner) lowers alice to member.
	f, b, c, snap := setup(t, admin(logs.OrgOwner))
	ctx, org := f.w.ctx, f.org.Org
	_, err := f.a.e.RemoveMember(ctx, f.a.d, org, acct(c))
	ok(t, err)
	f.w.restore(snap, f.a, b, c)
	_, err = b.e.SetOrgRole(ctx, b.d, org, acct(f.a), logs.OrgMember)
	ok(t, err)
	_, err = f.a.e.ResolveLogFork(ctx, f.a.d, orgID(org), yesFork)
	want(t, err, logs.ErrFork)
	if re := (*logs.RuleError)(nil); !errors.As(err, &re) || re.Rule != "FR-8" {
		t.Fatalf("refused by %v", err) // before the user is asked, not by an entry's append
	}

	// A lowers bob; bob anchors on B.
	f, b, c, snap = setup(t, admin(logs.OrgAdmin))
	ctx, org = f.w.ctx, f.org.Org
	_, err = f.a.e.SetOrgRole(ctx, f.a.d, org, acct(b), logs.OrgMember)
	ok(t, err)
	f.w.restore(snap, f.a, b, c)
	ok(t, b.e.AnchorOrg(ctx, b.d, org))
	_, err = f.a.e.ResolveLogFork(ctx, f.a.d, orgID(org), func(fk sync.LogFork) bool {
		return len(fk.Carry.Roles) == 1 && fk.Carry.Roles[0].Role == string(logs.OrgMember)
	})
	want(t, err, logs.ErrFork)

	// A removes carol; bob anchors on B; the upload fails, then the served genesis is replaced.
	f, b, c, snap = setup(t, admin(logs.OrgAdmin))
	ctx, org = f.w.ctx, f.org.Org
	_, err = f.a.e.RemoveMember(ctx, f.a.d, org, acct(c))
	ok(t, err)
	f.w.restore(snap, f.a, b, c)
	ok(t, b.e.AnchorOrg(ctx, b.d, org))
	f.a.withFaults(failOn("AppendLog"))
	before := f.a.e.State()
	_, err = f.a.e.ResolveLogFork(ctx, f.a.d, orgID(org), yesFork)
	want(t, err, errBoom)
	if f.a.e.State().Logs.Orgs[0] != before.Logs.Orgs[0] {
		t.Fatal("a failed upload moved the mark")
	}
	if ob := f.a.e.Outbox(); len(ob) != 1 || ob[0].Kind != sync.FollowOrgMember || ob[0].Target != acct(c) {
		t.Fatalf("outbox %+v", ob)
	}
	f.a.withRewriter(&rewriter{log: func(l logs.LogID, out [][]byte) [][]byte {
		if l != orgID(org) {
			return out
		}
		return append(out, out[len(out)-1])
	}})
	_, err = f.a.e.LogForkOf(ctx, orgID(org))
	want(t, err, logs.ErrChain)
	f.a.withRewriter(&rewriter{log: func(l logs.LogID, out [][]byte) [][]byte {
		if l != orgID(org) {
			return out
		}
		return fakeLog(t, org)
	}})
	_, err = f.a.e.LogForkOf(ctx, orgID(org))
	want(t, err, crypto.ErrKeyChanged)
}

// TestResolveLogForkDevice: only a device that may write resolves: not one whose account log forked (FR-4), not one
// that has not adopted the current AK.
func TestResolveLogForkDevice(t *testing.T) {
	w, _, y, v := accountForkWithAnchor(t)
	_, err := y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
	_, err = y.e.ResolveLogFork(w.ctx, y.d, vaultID(v), yesFork)
	want(t, err, logs.ErrFork)

	w = newWorld(t)
	x := w.create("laptop")
	_, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z := x.pair("phone")
	var rc logs.ID
	for _, au := range x.d.Log().Authorities() {
		if au.Kind == logs.AuthorityRecovery {
			rc = au.ID
		}
	}
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), rc)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z.withFaults(failOn("GetEnvelopes"))
	_, err = z.e.SyncAccount(w.ctx)
	want(t, err, errBoom)
	_, err = z.e.ResolveLogFork(w.ctx, z.d, vaultID(z.vault), yesFork)
	want(t, err, account.ErrAKOutdated)
}

// TestOrgLogForkCarryRole (FR-7): a role the abandoned branch lowered is carried over with set-role (quorum format).
func TestOrgLogForkCarryRole(t *testing.T) {
	f := newFam(t)
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	b, d := f.join(t, "bob"), f.join(t, "dave")
	for _, x := range []*dev{b, d} {
		_, err := a.e.SetOrgRole(ctx, a.d, org, acct(x), logs.OrgAdmin)
		ok(t, err)
	}
	for _, x := range []*dev{a, b, d} {
		x.route()
	}
	_, err := d.e.SyncOrg(ctx, org)
	ok(t, err)
	snap := f.w.srv.Clone()
	_, err = a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgMember)
	ok(t, err)
	f.w.restore(snap, a, b, d)
	ok(t, d.e.AnchorOrg(ctx, d.d, org))
	_, err = a.e.ResolveLogFork(ctx, a.d, orgID(org), func(fk sync.LogFork) bool {
		return len(fk.Carry.Roles) == 1 && fk.Carry.Roles[0].Role == string(logs.OrgMember)
	})
	ok(t, err)
	o, err := d.e.SyncOrg(ctx, org)
	ok(t, err)
	if r, _ := o.RoleAt(acct(b), o.Head()); r != logs.OrgMember {
		t.Fatalf("bob is %q", r)
	}
}

// TestOrgLogForkCarryRefused (FR-7, OL-2): a resolver authorised on both branches whose carry-over B does not take
// (removing alice, whom A removed, would leave B without an owner because B demoted bob) uploads nothing.
func TestOrgLogForkCarryRefused(t *testing.T) {
	f := newFam(t)
	ctx, org, a := f.w.ctx, f.org.Org, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	_, err := a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgOwner)
	ok(t, err)
	_, err = a.e.SetOrgRole(ctx, a.d, org, acct(c), logs.OrgAdmin)
	ok(t, err)
	for _, x := range []*dev{a, b, c} {
		x.route()
		_, err = x.e.SyncOrg(ctx, org)
		ok(t, err)
	}
	snap := f.w.srv.Clone()
	_, err = b.e.RemoveMember(ctx, b.d, org, acct(a)) // branch A: bob removes alice
	ok(t, err)
	_, err = c.e.SyncOrg(ctx, org)
	ok(t, err)
	f.w.restore(snap, a, b, c)
	_, err = a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgMember) // branch B: alice demotes bob
	ok(t, err)
	writes := f.w.srv.Writes()
	_, err = c.e.ResolveLogFork(ctx, c.d, orgID(org), yesFork)
	want(t, err, logs.ErrMalformed)
	if f.w.srv.Writes() != writes {
		t.Fatal("a refused carry-over was uploaded")
	}
}
