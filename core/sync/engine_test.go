package sync_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

func TestSmoke(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	item := logs.NewID()
	revs := x.write(item, login("bank"))
	if len(revs) != 1 {
		t.Fatalf("%d revisions", len(revs))
	}
	rev, err := x.e.Open(x.vault, item)
	ok(t, err)
	p, err := rev.Plain()
	ok(t, err)
	if p.Title != "bank" {
		t.Fatal(p.Title)
	}
	x.write(item, login("bank 2"))
	x.reopen()
	// Restored state: blobs are fetched on the next sync.
	_, err = x.e.Open(x.vault, item)
	want(t, err, sync.ErrMissing)
	_, err = x.e.Open(x.vault, logs.NewID())
	want(t, err, sync.ErrNotFound)
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	n, err := x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	rev, err = x.e.Open(x.vault, item)
	ok(t, err)
	if rev.Header.Rev != 1 {
		t.Fatal(rev.Header.Rev)
	}
	// Accessors.
	if x.e.State().Counter == 0 || x.e.Authority() == nil || x.e.VaultLog(x.vault).Len() != 1 {
		t.Fatal("accessors")
	}
	if x.e.Author().Account != items.ID(x.d.Log().Account()) {
		t.Fatal("author")
	}
	want(t, x.e.AddTK(x.vault, 0, bytes.Repeat([]byte{9}, 32)), logs.ErrTKCommit)
}

func TestOpen(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	_, err := x.open(func(c *sync.Config) { c.StateKey = bytes.Repeat([]byte{1}, 32) })
	want(t, err, sync.ErrState)
	_, err = x.open(func(c *sync.Config) { c.Server = "https://other.example.org" })
	want(t, err, sync.ErrState)
	y := w.create("other")
	_, err = x.open(func(c *sync.Config) { c.Account = y.d })
	want(t, err, sync.ErrState)
	_, err = x.open(func(c *sync.Config) { c.Store = failingStore{Store: x.store, load: errBoom} })
	want(t, err, errBoom)
	// A stored state that demands a newer format version (CS-1).
	st := x.e.State()
	st.MinVersion = logs.Version + 1
	b, err := sync.SealState(x.key, st)
	ok(t, err)
	ok(t, x.store.Save(sync.StateFile, b))
	_, err = x.open(func(*sync.Config) {})
	want(t, err, logs.ErrUnsupportedVersion)
}

func TestRunFailures(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	want(t, x.e.SetStatus("trusted"), sync.ErrInvalid)
	ok(t, x.e.SetStatus(sync.StatusUnconfirmed))
	if x.e.State().Status != sync.StatusUnconfirmed {
		t.Fatal("status not persisted")
	}
	e, err := x.open(func(c *sync.Config) { c.Store = failingStore{Store: x.store, save: errBoom} })
	ok(t, err)
	want(t, e.SetStatus(sync.StatusConfirmed), errBoom)
	e, err = x.open(func(c *sync.Config) { c.Store, c.StateKey = sync.NewMemStore(), []byte{1} })
	ok(t, err)
	want(t, e.SetStatus(sync.StatusConfirmed), sync.ErrInvalid)
}

func TestSyncAccount(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	before := x.e.State()
	x.withFaults(failOn("GetLog"))
	_, err := x.e.SyncAccount(w.ctx)
	want(t, err, errBoom)
	_, err = x.e.Sync(w.ctx)
	want(t, err, errBoom)
	x.withFaults(failOn("GetHeads"))
	_, err = x.e.Sync(w.ctx)
	want(t, err, errBoom)
	x.reopen()

	// A passkey added by this device: another device is notified (AL-11).
	y := x.pair("phone")
	out, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), logs.NewID(), []byte("cred"), true, "key")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	notices, err := y.e.SyncAccount(w.ctx)
	ok(t, err)
	if len(notices) != 1 || notices[0].Type != logs.TypeAddAuthority || len(notices[0].Signers) != 1 ||
		notices[0].Signers[0] != x.holder {
		t.Fatalf("notices %+v", notices)
	}

	// Rollback: a server that hides the newest entry (FR-2).
	snapshot := x.e.State()
	rolled := w.srv.Session(x.d.Log().Account()).AsOf(w.srv.Writes() - 3)
	x.tr = rolled
	x.reopen()
	_, err = x.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrRollback, logs.ErrRollback, items.ErrRollback)
	if x.e.State().Logs.Account != snapshot.Logs.Account {
		t.Fatal("rollback moved the high-water mark")
	}
	if before.Counter >= snapshot.Counter {
		t.Fatal("counter did not grow")
	}

	// An undecodable entry from the server.
	x.tr = w.srv.Session(x.d.Log().Account())
	x.reopen()
	head := x.d.Log().Head()
	ok(t, x.tr.AppendLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: x.d.Log().Account()},
		sync.Append{Seq: head.Seq + 1, Prev: &head.Hash, Bytes: []byte{0xff}}))
	_, err = x.e.SyncAccount(w.ctx)
	want(t, err, logs.ErrMalformed)
}

// TestAccountFork: a device whose own entry the server acknowledged and then withheld sees the server's entry at
// that seq (FR-2, FR-4); after a resolve-fork it stays stopped until its user accepts the resolution (FR-5). (An entry the
// server never acknowledged is a lost race, account.ErrUnacknowledged, 05 §18.)
func TestAccountFork(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	offline, err := y.d.AddCredential([]byte("y"), "y") // acknowledged, then withheld
	ok(t, err)
	ok(t, y.d.Acknowledge(offline.Account[0].Ref()))
	out, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	before := y.e.State().Logs.Account
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork, logs.ErrFork)
	if y.e.State().Logs.Account != before {
		t.Fatal("fork moved the high-water mark")
	}
	served, err := w.srv.Session(x.d.Log().Account()).GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: x.d.Log().Account()}, 0)
	ok(t, err)
	var keep []*logs.Entry
	for _, b := range served {
		e, err := logs.Decode(b)
		ok(t, err)
		keep = append(keep, e)
	}
	envs := account.Envelopes{}
	for _, a := range x.d.Log().Authorities() {
		kid := a.Kid()
		got, err := x.tr.GetEnvelopes(w.ctx, kid[:], 0)
		ok(t, err)
		for _, env := range got {
			seq := *env.LogSeq
			entry, _ := x.d.Log().Entry(seq)
			envs[account.EnvelopeKey{Entry: entry.Hash(), Recipient: kid}] = env.Payload
		}
	}
	out, err = x.d.ResolveFork(account.ResolveParams{Keep: keep, Abandon: offline.Account[0].Ref(), Code: codes[0],
		Envelopes: envs, Personal: x.e.VaultLog(x.vault)})
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	// y never switches on its own (FR-4); its mark stays.
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork, logs.ErrFork)
	if y.e.State().Logs.Account != before {
		t.Fatal("fork moved the high-water mark")
	}
	// The user declines, then accepts the resolution after comparing both entries (FR-5).
	var shown sync.Fork
	err = y.e.AcceptResolution(w.ctx, y.d, func(f sync.Fork) bool { shown = f; return false })
	want(t, err, sync.ErrDeclined)
	if shown.Own.Hash() != offline.Account[0].Hash() || len(shown.OwnSigners) != 1 || len(shown.ServedSigners) != 1 {
		t.Fatalf("fork shown: %+v", shown)
	}
	y.resealState(func(st *sync.ClientState) { st.Written = []sync.HeadRef{{Vault: logs.ID{0xff}, Seq: 1}} })
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	st := y.e.State()
	if len(st.Written) != 0 { // signed on the abandoned branch (07 CS-13b)
		t.Fatalf("own heads %v", st.Written)
	}
	if len(st.Switches) != 1 || st.Switches[0].Abandoned != offline.Account[0].Ref() || st.Logs.Account != x.d.Log().Head() {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	if !y.d.AKCurrent() || y.d.Forked() {
		t.Fatal("rotation of the resolution not adopted")
	}
	// Nothing left to resolve.
	want(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }), sync.ErrInvalid)
	y.reopen()
	if len(y.e.State().Switches) != 1 {
		t.Fatal("switch not persisted")
	}
}

// TestAcceptResolutionRejects: a served branch that fails FR-5 is not accepted even on the user's yes, a mark the
// copy does not hold stops before the user is asked, and transport failures are returned.
func TestAcceptResolutionRejects(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	_, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	offline, err := y.d.AddCredential([]byte("y"), "y")
	ok(t, err)
	ok(t, y.d.Acknowledge(offline.Account[0].Ref()))
	out, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	yes := func(sync.Fork) bool { return true }
	err = y.e.AcceptResolution(w.ctx, y.d, yes) // no resolve-fork at all
	want(t, err, sync.ErrFork, logs.ErrFork)
	// The device refused it (FR-5), not a later sync of the unchanged copy (FR-2).
	if re := (*logs.RuleError)(nil); !errors.As(err, &re) || re.Rule != "FR-5" {
		t.Fatalf("refusal: %v", err)
	}
	y.withFaults(failOn("GetLog"))
	want(t, y.e.AcceptResolution(w.ctx, y.d, yes), errBoom)
	// A mark beyond the copy (a state from a longer copy): rollback, before anything is shown.
	y.reopen()
	st := y.e.State()
	st.Logs.Account = logs.LogRef{Seq: 40, Hash: logs.Hash{1}}
	sealed, err := sync.SealState(y.key, st)
	ok(t, err)
	ok(t, y.store.Save(sync.StateFile, sealed))
	y.reopen()
	want(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { t.Fatal("asked"); return true }), sync.ErrRollback)
}

// TestFreshReplica: a verifier without a local copy (LogReplica) validates a served log in a scratch copy first, so
// a rollback or fork below its high-water mark is detected and does not poison the copy.
func TestFreshReplica(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	acct := x.d.Log().Account()
	store, key, holder := sync.NewMemStore(), bytes.Repeat([]byte{5}, 32), logs.NewID()
	open := func(tr sync.Transport) (*sync.Engine, *sync.LogReplica) {
		r := sync.NewLogReplica(acct)
		e, err := sync.Open(sync.Config{Transport: tr, Store: store, StateKey: key, Account: r, Holder: holder,
			Server: origin, Joined: sync.JoinedPairing, Status: sync.StatusConfirmed, Now: func() uint64 { return w.clock }})
		ok(t, err)
		return e, r
	}
	e, _ := open(w.srv.Session(acct))
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
	hwm := e.State().Logs.Account
	if hwm.Seq != 1 {
		t.Fatal(hwm)
	}
	e, r := open(w.srv.Session(acct).AsOf(1))
	_, err = e.SyncAccount(w.ctx)
	want(t, err, sync.ErrRollback)
	if r.Log().Len() != 0 {
		t.Fatal("the replica was poisoned by a rollback")
	}
	// A forked branch: another entry at seq 1, signed by the stolen device key.
	branch := memserver.New(func() uint64 { return w.clock })
	g, _ := x.d.Log().Entry(0)
	alt := accountEntry(t, acct, g, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("z"),
		Name: bytes.Repeat([]byte{1}, 100)}, stealKeys(t, x.d))
	bs := branch.Session(acct)
	for _, en := range []*logs.Entry{g, alt} {
		ok(t, bs.AppendLog(w.ctx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
	}
	e, r = open(bs)
	_, err = e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
	if r.Log().Len() != 0 {
		t.Fatal("the replica was poisoned by a fork")
	}
	// A branch with an entry by an unknown key fails in the scratch copy.
	bad := accountEntry(t, acct, g, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("z"),
		Name: bytes.Repeat([]byte{1}, 100)}, crypto.GenerateAuthorityKeys())
	branch = memserver.New(func() uint64 { return w.clock })
	bs = branch.Session(acct)
	for _, en := range []*logs.Entry{g, bad} {
		ok(t, bs.AppendLog(w.ctx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
	}
	e, r = open(bs)
	_, err = e.SyncAccount(w.ctx)
	want(t, err, logs.ErrUnauthorised)
	if r.Log().Len() != 0 {
		t.Fatal("the replica was poisoned by an invalid entry")
	}
	e, _ = open(w.srv.Session(acct))
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
}

// TestPeers: the account logs of other signers and authors are fetched once per operation, recorded as seen and
// checked against the pin (PN-1, PN-3, FR-2 for peers).
func TestPeers(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	item := logs.NewID()
	b.writeIn(v.id, item, login("by bob"))
	_, err := a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	st := a.e.State()
	if len(st.Peers) != 1 || st.Peers[0].Account.Account != b.d.Log().Account() || st.Peers[0].State != sync.PinSeen {
		t.Fatalf("peers %+v", st.Peers)
	}
	// Reading bob's revision outside a sync uses the peer copy of the last operation.
	if _, err := a.e.Open(v.id, item); err != nil {
		t.Fatal(err)
	}
	// The peer's log cannot be fetched.
	a.withFaults(failOn("GetLog", b.d.Log().Account()))
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, errBoom)
	a.reopen()

	// Bob adds an entry; then the server hides it from alice: rollback of a peer log, detected by the live copy and
	// by a fresh copy after a restart.
	out, err := b.d.AddCredential([]byte("b"), "b")
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, out))
	hs := harness.New(w.srv)
	a.tr = hs.Client("alice", a.d.Log().Account())
	a.reopen()
	_, err = a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	b.writeIn(v.id, item, login("again")) // alice must validate bob's newest position
	hs.Add(harness.StaleIdentity(harness.Sel{ID: b.d.Log().Account()}, b.d.Log().Head().Seq))
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, sync.ErrRollback)
	a.reopen()
	want(t, a.e.SyncVaultLog(w.ctx, v.id), sync.ErrRollback) // the grant names bob: his log is validated
	hs.Reset()
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	ok(t, a.e.AddTK(v.id, 0, v.tk))
	_, err = a.e.SyncVault(w.ctx, v.id)
	ok(t, err)

	// A pin with another genesis kid and no seen position: crypto.ErrKeyChanged (PN-3).
	st = a.e.State()
	st.Peers[0].Account.Genesis = crypto.Kid{1}
	st.Peers[0].Seen = logs.LogRef{}
	st.Copies = nil // a copy ends at the pin's position (07 CS-16)
	sealed, err := sync.SealState(a.key, st)
	ok(t, err)
	ok(t, a.store.Save(sync.StateFile, sealed))
	a.tr = w.srv.Session(a.d.Log().Account())
	a.reopen()
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, crypto.ErrKeyChanged)
}

func TestErrorsAreTyped(t *testing.T) {
	if !errors.Is(sync.ErrRollback, items.ErrRollback) {
		t.Fatal("stand-in")
	}
}

// TestPublishAfterPublish: Create, Publish, AddRecoveryCodes, Publish (regression: the second Publish syncs a log that
// the engine fetches from the replica's length while the new entries are still pending, 05 §18).
func TestPublishAfterPublish(t *testing.T) {
	w := newWorld(t)
	d, out, err := account.Create(opts("laptop"))
	ok(t, err)
	x := w.device(d, w.srv.Session(d.Log().Account()), sync.JoinedGenesis)
	ok(t, x.e.Publish(w.ctx, out))
	if len(d.Pending()) != 0 {
		t.Fatal("genesis pending after Publish")
	}
	_, out, err = d.AddRecoveryCodes()
	ok(t, err)
	if len(d.Pending()) != account.RecoverySetSize {
		t.Fatal("pending before Publish")
	}
	ok(t, x.e.Publish(w.ctx, out))
	if len(d.Pending()) != 0 || x.e.State().Logs.Account != d.Log().Head() {
		t.Fatal("not acknowledged")
	}
	out, err = d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	x.reopen()
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
}

// TestPublishInTwoSteps (RB-8, OI-32): Create and AddRecoveryCodes commit locally, then the genesis output is published
// alone and the codes in a second Publish. The engine fetches the account log from the acknowledged prefix, not
// from the end of the local copy, so the first sync sees the server's genesis instead of an empty log (which RB-2
// would report as a lost race).
func TestPublishInTwoSteps(t *testing.T) {
	w := newWorld(t)
	d, out, err := account.Create(opts("laptop"))
	ok(t, err)
	_, rec, err := d.AddRecoveryCodes()
	ok(t, err)
	x := w.device(d, w.srv.Session(d.Log().Account()), sync.JoinedGenesis)
	ok(t, x.e.Publish(w.ctx, out))
	if n := len(d.Pending()); n != account.RecoverySetSize {
		t.Fatalf("%d entries pending after the genesis, want the codes", n)
	}
	if x.e.State().Logs.Account.Seq != 0 {
		t.Fatalf("mark %v after the genesis", x.e.State().Logs.Account)
	}
	ok(t, x.e.Publish(w.ctx, rec))
	if len(d.Pending()) != 0 || x.e.State().Logs.Account != d.Log().Head() {
		t.Fatal("codes not acknowledged")
	}
	n, err := x.e.LoadKeyring(w.ctx, d)
	ok(t, err)
	if n != 1 {
		t.Fatalf("keyring: %d keys", n)
	}
}

// TestEmptyAccountLog: a verifier of an account whose log the server holds nothing of keeps a zero mark.
func TestEmptyAccountLog(t *testing.T) {
	w := newWorld(t)
	acct := logs.NewID()
	e, err := sync.Open(sync.Config{Transport: w.srv.Session(acct), Store: sync.NewMemStore(), StateKey: kek,
		Account: sync.NewLogReplica(acct), Holder: logs.NewID(), Server: origin, Now: func() uint64 { return 1 }})
	ok(t, err)
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
	if e.State().Logs.Account != (logs.LogRef{}) {
		t.Fatal("mark without entries")
	}
}
