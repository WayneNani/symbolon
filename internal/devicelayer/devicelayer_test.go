package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var errInjected = errors.New("injected")

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// faulty is the transport of a device: the memserver with failures by method.
type faulty struct {
	sync.Transport
	fail    map[string]error
	hook    func(m string) error // consulted before fail, if set
	drops   bool                 // heads are acknowledged and not kept (04 SY-9)
	old     bool                 // a server from before 04 SY-10
	revoked []logs.ID
}

func (f *faulty) err(m string) error {
	if f.hook != nil {
		if err := f.hook(m); err != nil {
			return err
		}
	}
	return f.fail[m]
}

func (f *faulty) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if err := f.err("GetHeads"); err != nil {
		return sync.HeadPage{}, err
	}
	p, err := f.Transport.GetHeads(ctx, v, from)
	p.Binds = p.Binds && !f.old
	return p, err
}

func (f *faulty) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if err := f.err("AppendLog"); err != nil {
		return err
	}
	return f.Transport.AppendLog(ctx, id, e)
}

func (f *faulty) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if err := f.err("PutHead"); err != nil {
		return err
	}
	if f.drops {
		return nil
	}
	return f.Transport.PutHead(ctx, v, h)
}

func (f *faulty) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if err := f.fail["GetLog:"+string(id.Kind)]; err != nil {
		return nil, err
	}
	return f.Transport.GetLog(ctx, id, from)
}

func (f *faulty) GetEnvelopes(ctx context.Context, r []byte, after uint64) ([]sync.Envelope, error) {
	if err := f.err("GetEnvelopes"); err != nil {
		return nil, err
	}
	return f.Transport.GetEnvelopes(ctx, r, after)
}

func (f *faulty) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if err := f.err("GetVaultEnvelopes"); err != nil {
		return nil, err
	}
	return f.Transport.GetVaultEnvelopes(ctx, v, after)
}

func (f *faulty) PutVaultEnvelope(ctx context.Context, v, a logs.ID, seq uint64, p []byte) (uint64, error) {
	if err := f.err("PutVaultEnvelope"); err != nil {
		return 0, err
	}
	return f.Transport.PutVaultEnvelope(ctx, v, a, seq, p)
}

func (f *faulty) RevokeAuthority(_ context.Context, id logs.ID) error {
	if err := f.err("RevokeAuthority"); err != nil {
		return err
	}
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *faulty) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	if err := f.err("ListOrgProposals"); err != nil {
		return nil, err
	}
	return f.Transport.ListOrgProposals(ctx, org)
}

// store is a file store whose saves and loads can fail.
type store struct {
	sync.Store
	failSave, failLoad error
}

func (s *store) Save(name string, b []byte) error {
	if s.failSave != nil {
		return s.failSave
	}
	return s.Store.Save(name, b)
}

func (s *store) Load(name string) ([]byte, error) {
	if s.failLoad != nil {
		return nil, s.failLoad
	}
	return s.Store.Load(name)
}

// world is a memserver with one account ("phone") that has recovery codes, a secrets vault with an item, an org it
// owns and an org vault of bob's org shared with it, in which it only writes.
type world struct {
	t       *testing.T
	ctx     context.Context
	now     uint64
	srv     *memserver.Server
	d       *account.Device
	eng     *sync.Engine
	tr      *faulty
	files   *store
	estore  *store
	notices []string
	saves   int
	secrets logs.ID
	shared  logs.ID
	org     logs.ID
	codes   []string
	bob     logs.ID // the account that shares w.shared, admin of bobOrg
	bobOrg  logs.ID // bob's org, of which the account is a member
	bobD    *account.Device
	bobEng  *sync.Engine
}

func (w *world) clock() uint64 { w.now++; return w.now }

func platform() []byte { return bytes.Repeat([]byte{7}, 32) }

func (w *world) opts() account.Options {
	return account.Options{Platform: platform(), Storage: logs.StorageSoftware, Name: "phone", Now: w.clock}
}

func (w *world) open(d *account.Device) *sync.Engine {
	w.t.Helper()
	w.tr = &faulty{Transport: w.srv.Session(d.Log().Account()), fail: map[string]error{}}
	w.estore = &store{Store: sync.NewMemStore()}
	e, err := sync.Open(sync.Config{Transport: w.tr, Store: w.estore, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: d, Holder: d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	return e
}

// reopen opens the device's engine again over its stored client state, as a new process does.
func (w *world) reopen() {
	w.t.Helper()
	e, err := sync.Open(sync.Config{Transport: w.tr, Store: w.estore, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	w.eng = e
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, ctx: context.Background(), now: 1_800_000_000, files: &store{Store: sync.NewMemStore()}}
	w.srv = memserver.New(func() uint64 { return w.now })
	d, out, err := account.Create(w.opts())
	must(t, err)
	texts, codes, err := d.AddRecoveryCodes()
	must(t, err)
	w.d, w.eng, w.codes = d, w.open(d), texts
	must(t, w.eng.Publish(w.ctx, out))
	must(t, w.eng.Publish(w.ctx, codes))
	_, err = w.eng.LoadKeyring(w.ctx, d)
	must(t, err)
	pv, _ := d.Log().PersonalVault()
	_, err = w.eng.SyncVault(w.ctx, pv)
	must(t, err)
	w.put(pv, "Mail")
	w.secrets, err = w.eng.CreateVault(w.ctx, d, logs.VaultSecrets, nil)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, w.secrets)
	must(t, err)
	w.put(w.secrets, "db")
	ref, err := w.eng.CreateOrg(w.ctx, d)
	must(t, err)
	w.org = ref.Org

	// bob shares a vault with write access.
	bd, bout, err := account.Create(account.Options{Platform: platform(), Storage: logs.StorageSoftware, Name: "bob",
		Now: w.clock})
	must(t, err)
	be, err := sync.Open(sync.Config{Transport: w.srv.Session(bd.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x18}, 32), Account: bd, Holder: bd.Authority(), Server: "https://vault.example.org",
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
	must(t, err)
	must(t, be.Publish(w.ctx, bout))
	_, err = be.LoadKeyring(w.ctx, bd)
	must(t, err)
	ref2, err := be.CreateOrg(w.ctx, bd) // co-members read each other's account logs
	must(t, err)
	inv, err := be.Invite(w.ctx, ref2.Org)
	must(t, err)
	must(t, w.eng.JoinOrg(w.ctx, inv))
	_, err = be.SyncOrg(w.ctx, ref2.Org)
	must(t, err)
	must(t, be.AddMember(w.ctx, bd, ref2.Org, d.Log().Account()))
	w.shared, err = be.CreateVault(w.ctx, bd, logs.VaultShared, &ref2.Org)
	must(t, err)
	must(t, be.Grant(w.ctx, bd, w.shared, []sync.Share{{Account: d.Log().Account(), Role: logs.RoleWrite}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, d, w.shared)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, w.shared)
	must(t, err)
	w.put(w.shared, "geteilt")
	w.bob, w.bobOrg, w.bobD, w.bobEng = bd.Log().Account(), ref2.Org, bd, be
	return w
}

// put writes an item into a vault.
func (w *world) put(vault logs.ID, title string) {
	w.t.Helper()
	w.putWith(w.eng, w.d, vault, title)
}

// putWith writes an item into a vault with the given engine and device.
func (w *world) putWith(e *sync.Engine, d *account.Device, vault logs.ID, title string) {
	w.t.Helper()
	item := logs.NewID()
	k := e.VaultState(vault).NextRevisionKey(items.ID(item))
	pos, epoch := e.Position(vault)
	tk, err := e.Keys().TK(items.ID(vault), epoch)
	must(w.t, err)
	s, err := items.Seal(k, tk, d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: e.Author()},
		&items.Plain{Type: items.TypeNote, Title: title})
	must(w.t, err)
	step, err := e.NextHead(vault, d.Identity(), []*items.Sealed{s})
	must(w.t, err)
	_, err = e.WriteHead(w.ctx, vault, step, []*items.Sealed{s})
	must(w.t, err)
}

func (w *world) session() *Session {
	return &Session{Eng: w.eng, D: w.d, Conn: w.tr, Files: w.files,
		Seal:     func(b []byte) []byte { return append([]byte("sealed:"), b...) },
		Save:     func() error { w.saves++; return nil },
		Writable: func() error { return nil },
		Notice:   func(m string) { w.notices = append(w.notices, m) },
		Describe: func(err error) string { return "described " + err.Error() },
		Vaults: func() ([]Vault, error) {
			return []Vault{{ID: w.secrets, Name: "secrets"}, {ID: w.shared, Name: "shared"}}, nil
		},
		Orgs: func() ([]Org, error) {
			return []Org{{ID: w.org, Name: "team"}, {ID: logs.NewID(), Name: "unpinned"}}, nil
		},
	}
}

// code returns a recovery authority of the account.
func (w *world) code() logs.ID {
	for _, a := range w.d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery && !a.Removed {
			return a.ID
		}
	}
	w.t.Fatal("no recovery code")
	return logs.ID{}
}

func (w *world) removal() (*account.Output, logs.ID) {
	w.t.Helper()
	id := w.code()
	out, err := w.d.RemoveAndRotate(logs.ReasonRemoval, w.eng.VaultLog(w.personal()), id)
	must(w.t, err)
	return out, id
}

func (w *world) personal() logs.ID {
	pv, _ := w.d.Log().PersonalVault()
	return pv
}

// TestRotatePublish (05 §6, RV-5, AN-2): a removal is uploaded with a journal that is cleared afterwards, the removed
// authority is revoked at the server, and every vault and the org are re-anchored by the new identity.
func TestRotatePublish(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotatePublish(w.ctx, out, id))
	if len(w.tr.revoked) != 1 || w.tr.revoked[0] != id || w.saves != 1 {
		t.Fatalf("revoked %v, saves %d", w.tr.revoked, w.saves)
	}
	if j, err := LoadJournal(w.files); err != nil || j != nil {
		t.Fatalf("journal %v %v", j, err)
	}
	if w.d.AKEpoch() != 1 {
		t.Fatalf("epoch %d", w.d.AKEpoch())
	}
	if err := w.eng.VaultLog(w.secrets).Pending(); err != nil {
		t.Fatalf("secrets vault not re-anchored: %v", err)
	}
	o, err := w.eng.SyncOrg(w.ctx, w.org)
	must(t, err)
	if o.Pending() != nil {
		t.Fatal("org not re-anchored")
	}
	if len(s.Eng.Revocations()) != 0 {
		t.Fatal("revocations left")
	}
	s.ResumeRevocations(w.ctx) // nothing pending
	if len(w.notices) != 0 {
		t.Fatalf("notices %v", w.notices)
	}
}

// TestRotateFailures: each step of the upload and the re-anchoring reports its failure.
func TestRotateFailures(t *testing.T) {
	cases := []struct {
		name string
		prep func(w *world, s *Session)
	}{
		{"stage", func(w *world, _ *Session) { w.estore.failSave = errInjected }},
		{"journal", func(w *world, _ *Session) { w.files.failSave = errInjected }},
		{"clear", func(w *world, s *Session) {
			s.Save = func() error { w.files.failSave = errInjected; return nil } // after the upload
		}},
		{"upload", func(w *world, _ *Session) { w.tr.fail["AppendLog"] = errInjected }},
		{"save", func(_ *world, s *Session) { s.Save = func() error { return errInjected } }},
		{"revoke", func(w *world, _ *Session) { w.tr.fail["RevokeAuthority"] = errInjected }},
		{"vaults", func(_ *world, s *Session) { s.Vaults = func() ([]Vault, error) { return nil, errInjected } }},
		{"orgs", func(_ *world, s *Session) { s.Orgs = func() ([]Org, error) { return nil, errInjected } }},
		{"org", func(w *world, s *Session) {
			s.Orgs = func() ([]Org, error) {
				w.tr.fail["GetLog:org"] = errInjected // after the upload: the org log does not load
				return []Org{{ID: w.org, Name: "team"}}, nil
			}
		}},
		{"vault", func(w *world, s *Session) {
			s.Vaults = func() ([]Vault, error) {
				w.tr.fail["AppendLog"] = errInjected // the vault rotation fails
				return []Vault{{ID: w.secrets, Name: "secrets"}}, nil
			}
		}},
		{"personal head", func(w *world, s *Session) {
			s.Seal = func(b []byte) []byte {
				w.tr.fail["PutHead"] = errInjected // set while the journal is written: the upload works, heads fail
				return b
			}
			s.Orgs = func() ([]Org, error) { // the re-anchoring stops at the personal vault
				w.t.Error("org logs re-anchored after the personal vault failed")
				return nil, nil
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			s := w.session()
			out, id := w.removal()
			c.prep(w, s)
			err := s.RotatePublish(w.ctx, out, id)
			if err == nil {
				t.Fatal("no error")
			}
		})
	}
}

// TestRotateOldServer (05 §6, 04 HD-12): at a server from before SY-10 the account is not rotated, because the vaults it
// administers could not follow and would wait for their anchor. Nothing changes at the server or on the device.
func TestRotateOldServer(t *testing.T) {
	refused := func(w *world, err, why error, seq uint64) {
		t.Helper()
		if !errors.Is(err, ErrNotStarted) || !errors.Is(err, why) {
			t.Fatalf("got %v", err)
		}
		served, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
		must(t, err)
		if w.d.Log().Len() != seq || uint64(len(served)) != seq || w.d.AKEpoch() != 0 {
			t.Fatalf("log at %d, served %d, epoch %d", w.d.Log().Len(), len(served), w.d.AKEpoch())
		}
		if j, _ := LoadJournal(w.files); j != nil || len(w.eng.Revocations()) != 0 || w.saves != 0 {
			t.Fatalf("journal %v, revocations %v, %d saves", j, w.eng.Revocations(), w.saves)
		}
	}
	w := newWorld(t)
	s, before := w.session(), w.d.Log().Len()
	w.tr.old = true
	out, id := w.removal()
	refused(w, s.RotatePublish(w.ctx, out, id), sync.ErrOldServer, before)
	vaults := s.Vaults
	s.Vaults = func() ([]Vault, error) { return nil, errInjected }
	out, id = w.removal()
	refused(w, s.RotatePublish(w.ctx, out, id), errInjected, before)
	s.Vaults = func() ([]Vault, error) { return []Vault{{ID: logs.NewID(), Unsynced: true}}, nil } // it may be an admin
	out, id = w.removal()
	refused(w, s.RotatePublish(w.ctx, out, id), sync.ErrOldServer, before)
	w.tr.old = false
	w.tr.fail["GetHeads"] = errInjected
	s.Vaults = vaults
	out, id = w.removal()
	refused(w, s.RotatePublish(w.ctx, out, id), errInjected, before)
	delete(w.tr.fail, "GetHeads")
	out, id = w.removal()
	must(t, s.RotatePublish(w.ctx, out, id))

	// An account that administers no vault rotates at an old server as well.
	w = newWorld(t)
	w.tr.old = true
	s = w.session()
	s.Vaults = func() ([]Vault, error) { return []Vault{{ID: w.shared, Name: "shared"}}, nil }
	out, id = w.removal()
	must(t, s.RotatePublish(w.ctx, out, id))
	if w.d.AKEpoch() != 1 {
		t.Fatal("not rotated")
	}
}

// TestReanchorRefusedOrg (RV-3): an org the server no longer serves to the account is skipped.
func TestReanchorRefusedOrg(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	w.tr.fail["GetLog:org"] = sync.ErrForbidden
	s.Vaults = func() ([]Vault, error) { return []Vault{{ID: w.secrets, Name: "secrets"}}, nil }
	must(t, s.Reanchor(w.ctx))
	delete(w.tr.fail, "GetLog:org")
	if !OrgRefused(sync.ErrNotFound) || !OrgRefused(sync.ErrInvited) || OrgRefused(errInjected) {
		t.Fatal("OrgRefused")
	}
	if !errors.Is(staleErr(w.secrets, logs.ErrStaleIdentity), logs.ErrStaleIdentity) ||
		!strings.Contains(staleErr(w.secrets, logs.ErrStaleIdentity).Error(), "superseded identity") {
		t.Fatal("staleErr")
	}
	if staleErr(w.secrets, errInjected) != errInjected {
		t.Fatal("staleErr passes other errors")
	}
	// A vault this account only writes: no rotation, but a sync that fails is reported.
	w.tr.fail["GetHeads"] = errInjected
	if err := s.ReanchorVault(w.ctx, w.shared); !errors.Is(err, errInjected) {
		t.Fatalf("sync failure %v", err)
	}
}

// TestJournal (05 §18 RB-4): a journal written before an upload that broke off after the rotate entry reached the
// server restores the new state; the rest of the output is uploaded at the next start.
func TestJournal(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	saved := w.d.Saved()
	out, id := w.removal()
	must(t, s.Eng.StageRevocations([]logs.ID{id}))
	must(t, s.WriteJournal(out))
	// Only the account entries reach the server.
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account}))

	j, err := LoadJournal(w.files)
	must(t, err)
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	l, err := logs.ReplayAccount(w.d.Log().Account(), entries)
	must(t, err)
	open := func(sealed []byte) (*account.Saved, error) {
		return account.DecodeSaved(bytes.TrimPrefix(sealed, []byte("sealed:")))
	}
	d, applied, err := RestoreWithJournal(l, saved, j, w.opts(), open)
	must(t, err)
	if !applied || d.AKEpoch() != 1 {
		t.Fatalf("applied %v, epoch %d", applied, d.AKEpoch())
	}
	w.d, w.eng = d, w.open(d)
	s = w.session()
	must(t, s.SettleJournal(w.ctx, j, true))
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	_, err = w.eng.LoadKeyring(w.ctx, d)
	must(t, err)
	if w.notices[0] != "an interrupted rotation is completed" {
		t.Fatalf("notices %v", w.notices)
	}
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("journal left")
	}

	// A journal that does not apply (the server does not hold its rotation) is dropped; none is no-op.
	_, applied, err = RestoreWithJournal(l, saved, &Journal{Saved: []byte("x")}, w.opts(), open)
	must(t, err)
	if applied {
		t.Fatal("a journal that does not open applied")
	}
	foreign := w.d.Saved()
	foreign.Authority = logs.NewID()
	_, applied, err = RestoreWithJournal(l, saved, &Journal{Saved: append([]byte("sealed:"), foreign.Encode()...)},
		w.opts(), open)
	must(t, err)
	if applied {
		t.Fatal("a foreign journal applied")
	}
	if _, applied, _ := RestoreWithJournal(l, saved, nil, w.opts(), open); applied {
		t.Fatal("no journal applied")
	}
	must(t, s.WriteJournal(&account.Output{}))
	must(t, s.SettleJournal(w.ctx, &Journal{}, false))
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("journal left")
	}
	must(t, s.SettleJournal(w.ctx, nil, false))
}

// TestJournalUnconfirmed (07 CS-23, UC-2): a device that lost its client state after the journal was written stays
// unconfirmed with the journal's state. It hands out the new AK, which no other device holds, and leaves the personal
// vault's rotate to a confirmed device; once it is confirmed itself, its next sync completes it.
func TestJournalUnconfirmed(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	saved := w.d.Saved()
	saved.Status = account.StatusUnconfirmed
	out, _ := w.removal()
	must(t, s.WriteJournal(out))
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account}))
	j, err := LoadJournal(w.files)
	must(t, err)
	l, err := FetchAccountLog(w.ctx, w.tr, w.d.Log().Account())
	must(t, err)
	open := func(sealed []byte) (*account.Saved, error) {
		return account.DecodeSaved(bytes.TrimPrefix(sealed, []byte("sealed:")))
	}
	d, applied, err := RestoreWithJournal(l, saved, j, w.opts(), open)
	must(t, err)
	if !applied || d.AKEpoch() != 1 || d.Status() != account.StatusUnconfirmed {
		t.Fatalf("applied %v, epoch %d, %s", applied, d.AKEpoch(), d.Status())
	}
	w.d, w.eng = d, w.open(d)
	s = w.session()
	must(t, s.SettleJournal(w.ctx, j, true))
	if w.notices[1] != "the personal vault's part of the rotation waits for a confirmed device" {
		t.Fatalf("notices %v", w.notices)
	}
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("journal left")
	}
	envs, err := w.tr.GetEnvelopes(w.ctx, sync.WrapRecipient(account.BlobKeyring), 0)
	must(t, err)
	if len(envs) < 2 {
		t.Fatalf("%d keyring wraps", len(envs))
	}
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	s.Writable = func() error { return logs.ErrUnconfirmed }
	if err := s.LoadKeyring(w.ctx); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("personal vault: %v", err)
	}
	s.Writable = func() error { return nil }
	s.Vaults = func() ([]Vault, error) { return nil, nil }
	s.Orgs = func() ([]Org, error) { return nil, nil }
	must(t, w.eng.LoadIdentity(w.ctx, d))
	must(t, d.ConfirmByHistory(d.Log().Head()))
	must(t, s.LoadKeyring(w.ctx))
	if s.personalOwed(nil) {
		t.Fatal("the rotate is still owed")
	}

	// Once the rotate is there, an unconfirmed device has nothing left that waits.
	w.d, _, err = RestoreWithJournal(l, saved, j, w.opts(), open)
	must(t, err)
	w.eng, w.notices = w.open(w.d), nil
	must(t, w.session().SettleJournal(w.ctx, j, true))
	if len(w.notices) != 1 {
		t.Fatalf("notices %v", w.notices)
	}
}

// TestJournalKept (RB-4): a journal whose rotation the served account log does not show (a rollback, a lagging
// replica) is kept for a later run, which would otherwise lose the new AK when the rotation reappears; only a served
// log that holds another entry at a journalled position drops it.
func TestJournalKept(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	saved := w.d.Saved()
	out, _ := w.removal()
	must(t, s.WriteJournal(out))
	j, err := LoadJournal(w.files)
	must(t, err)
	// The server serves the log without the rotation.
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	l, err := logs.ReplayAccount(w.d.Log().Account(), entries)
	must(t, err)
	open := func(sealed []byte) (*account.Saved, error) {
		return account.DecodeSaved(bytes.TrimPrefix(sealed, []byte("sealed:")))
	}
	d, applied, err := RestoreWithJournal(l, saved, j, w.opts(), open)
	must(t, err)
	if applied {
		t.Fatal("a journal applied without its rotation")
	}
	w.d, w.eng = d, w.open(d)
	s = w.session()
	must(t, s.SettleJournal(w.ctx, j, false))
	if j, _ := LoadJournal(w.files); j == nil {
		t.Fatal("the journal of a rotation the server may still show was dropped")
	}
	if len(w.notices) != 1 || !strings.Contains(w.notices[0], "journal is kept") {
		t.Fatalf("notices %v", w.notices)
	}
	// Another entry at the journalled position: the rotation can no longer reach this log.
	other, err := d.AddCredential([]byte("other"), "other")
	must(t, err)
	must(t, w.eng.Publish(w.ctx, other))
	if other.Account[0].Seq != out.Account[0].Seq {
		t.Fatal("setup: not the journalled position")
	}
	// A log that holds the journalled entries while the journal's state did not restore keeps it as well.
	must(t, s.WriteJournal(other))
	held, err := LoadJournal(w.files)
	must(t, err)
	must(t, s.SettleJournal(w.ctx, held, false))
	if j, _ := LoadJournal(w.files); j == nil {
		t.Fatal("the journal of a rotation the server holds was dropped")
	}
	must(t, s.SettleJournal(w.ctx, j, false))
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("the journal of a superseded rotation was kept")
	}
}

// TestJournalFailures: a journal that does not decode or load is an error, and so is one whose entries do not
// decode or whose upload fails.
func TestJournalFailures(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	must(t, w.files.Save(FileJournal, []byte{0xff}))
	if _, err := LoadJournal(w.files); !errors.Is(err, ErrJournal) {
		t.Fatalf("garbage: %v", err)
	}
	w.files.failLoad = errInjected
	if _, err := LoadJournal(w.files); !errors.Is(err, errInjected) {
		t.Fatalf("load: %v", err)
	}
	w.files.failLoad = nil
	must(t, w.files.Save(FileJournal, []byte{}))
	if j, err := LoadJournal(w.files); j != nil || err != nil {
		t.Fatalf("empty journal %v %v", j, err)
	}
	if j, err := LoadJournal(&store{Store: sync.NewMemStore()}); j != nil || err != nil {
		t.Fatalf("no journal %v %v", j, err)
	}
	for _, j := range []*Journal{{Account: [][]byte{{1}}}, {Vault: [][]byte{{1}}}} {
		if err := s.SettleJournal(w.ctx, j, true); err == nil {
			t.Fatal("undecodable entries accepted")
		}
	}
	if err := s.SettleJournal(w.ctx, &Journal{Account: [][]byte{{1}}}, false); err == nil {
		t.Fatal("undecodable entries of a journal that does not apply accepted")
	}
	out, _ := w.removal()
	must(t, s.WriteJournal(out))
	j, err := LoadJournal(w.files)
	must(t, err)
	w.tr.fail["GetLog:vault"] = errInjected
	if err := s.SettleJournal(w.ctx, j, true); !errors.Is(err, errInjected) {
		t.Fatalf("vault log: %v", err)
	}
	delete(w.tr.fail, "GetLog:vault")
	w.tr.fail["AppendLog"] = errInjected
	if err := s.SettleJournal(w.ctx, j, true); !errors.Is(err, errInjected) {
		t.Fatalf("upload: %v", err)
	}
	delete(w.tr.fail, "AppendLog")
	s.Save = func() error { return errInjected }
	if err := s.SettleJournal(w.ctx, j, true); !errors.Is(err, errInjected) {
		t.Fatalf("save: %v", err)
	}
}

// TestCompleteRotation (AL-5): removals whose rotate did not reach the server leave a pending rotation that the
// next writable run completes; an unwritable device leaves it.
func TestCompleteRotation(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	must(t, s.CompleteRotation(w.ctx)) // nothing pending
	saved := w.d.Saved()
	out, _ := w.removal()
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account[:1]})) // the removal without the rotate
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	l, err := logs.ReplayAccount(w.d.Log().Account(), entries)
	must(t, err)
	d, err := account.Restore(l, saved, w.opts())
	must(t, err)
	if !d.Log().PendingRotation() {
		t.Fatal("no pending rotation")
	}
	w.d, w.eng = d, w.open(d)
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	_, err = w.eng.LoadKeyring(w.ctx, d)
	must(t, err)
	pv, _ := d.Log().PersonalVault()
	_, err = w.eng.SyncVault(w.ctx, pv)
	must(t, err)
	s = w.session()
	s.Writable = func() error { return logs.ErrUnconfirmed }
	must(t, s.CompleteRotation(w.ctx))
	if !w.d.Log().PendingRotation() {
		t.Fatal("an unwritable device rotated")
	}
}

// TestCompleteRotationRotates: the pending rotation is completed and re-anchored.
func TestCompleteRotationRotates(t *testing.T) {
	w := newWorld(t)
	saved := w.d.Saved()
	out, _ := w.removal()
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account[:1]}))
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	l, err := logs.ReplayAccount(w.d.Log().Account(), entries)
	must(t, err)
	d, err := account.Restore(l, saved, w.opts())
	must(t, err)
	w.d, w.eng = d, w.open(d)
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	_, err = w.eng.LoadKeyring(w.ctx, d)
	must(t, err)
	pv, _ := d.Log().PersonalVault()
	_, err = w.eng.SyncVault(w.ctx, pv)
	must(t, err)
	s := w.session()
	s.Vaults = func() ([]Vault, error) { return nil, nil }
	must(t, s.CompleteRotation(w.ctx))
	if w.d.Log().PendingRotation() || w.notices[0] != "a pending rotation is completed" {
		t.Fatalf("pending %v, notices %v", w.d.Log().PendingRotation(), w.notices)
	}
	// The same run can write into the personal vault, which now has a new epoch.
	if _, epoch := w.eng.Position(pv); epoch == 0 {
		t.Fatal("the personal vault was not rotated")
	} else if _, err := w.eng.Keys().TK(items.ID(pv), epoch); err != nil {
		t.Fatalf("no key of the new epoch: %v", err)
	}
}

// TestResumeRevocations (RV-5): a revocation that failed after the upload is retried by a later run.
func TestResumeRevocations(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	w.tr.fail["RevokeAuthority"] = errInjected
	if err := s.RotateUpload(w.ctx, out, id); err == nil {
		t.Fatal("revocation failure not reported")
	}
	s.ResumeRevocations(w.ctx)
	if len(w.notices) != 1 || !strings.Contains(w.notices[0], "server-side revocation pending: described") {
		t.Fatalf("notices %v", w.notices)
	}
	delete(w.tr.fail, "RevokeAuthority")
	s.ResumeRevocations(w.ctx)
	if len(w.tr.revoked) != 1 || !strings.Contains(w.notices[1], "revoked 1 removed authority") {
		t.Fatalf("revoked %v, notices %v", w.tr.revoked, w.notices)
	}
}

// TestRelayGuard (13 QU-4): the guard records what a listing showed and refuses a listing that serves another payload
// under an expected id; a failing listing passes its error.
func TestRelayGuard(t *testing.T) {
	w := newWorld(t)
	g := &RelayGuard{Transport: w.tr}
	shown, err := g.Record(func() error {
		_, err := g.ListOrgProposals(w.ctx, w.org)
		return err
	})
	must(t, err)
	if len(shown) != 0 {
		t.Fatalf("shown %v", shown)
	}
	id := logs.NewID()
	list := []sync.RelayedProposal{{ID: id, Payload: []byte("a")}, {ID: logs.NewID(), Payload: []byte("b")}}
	g.Transport = staticRelay{Transport: w.tr, list: list}
	shown, err = g.Record(func() error { _, err := g.ListOrgProposals(w.ctx, w.org); return err })
	must(t, err)
	if string(shown[id]) != "a" || len(shown) != 2 {
		t.Fatalf("shown %v", shown)
	}
	must(t, g.Expect(map[logs.ID][]byte{id: []byte("a")}, func() error {
		_, err := g.ListOrgProposals(w.ctx, w.org)
		return err
	}))
	err = g.Expect(map[logs.ID][]byte{id: []byte("x")}, func() error {
		_, err := g.ListOrgProposals(w.ctx, w.org)
		return err
	})
	if !errors.Is(err, ErrProposalChanged) {
		t.Fatalf("swap: %v", err)
	}
	if _, err := g.ListOrgProposals(w.ctx, w.org); err != nil {
		t.Fatal("the expectation outlived Expect")
	}
	g.Transport = w.tr
	w.tr.fail["ListOrgProposals"] = errInjected
	if _, err := g.ListOrgProposals(w.ctx, w.org); !errors.Is(err, errInjected) {
		t.Fatalf("listing error %v", err)
	}
}

type staticRelay struct {
	sync.Transport
	list []sync.RelayedProposal
}

func (s staticRelay) ListOrgProposals(context.Context, logs.ID) ([]sync.RelayedProposal, error) {
	return s.list, nil
}

// restored restores the device of the world from the served account log with a saved state (as a new process).
func (w *world) restored(saved *account.Saved, j *Journal) (*account.Device, bool) {
	w.t.Helper()
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: w.d.Log().Account()}, 0)
	must(w.t, err)
	entries, err := logs.DecodeEntries(raw)
	must(w.t, err)
	l, err := logs.ReplayAccount(w.d.Log().Account(), entries)
	must(w.t, err)
	d, applied, err := RestoreWithJournal(l, saved, j, w.opts(), func(sealed []byte) (*account.Saved, error) {
		return account.DecodeSaved(bytes.TrimPrefix(sealed, []byte("sealed:")))
	})
	must(w.t, err)
	return d, applied
}

// TestJournalAfterCompleteUpload (RB-4): the process died after the whole upload but before the journal was
// cleared; the resume skips the personal-vault entries the server holds and uploads the envelopes again.
func TestJournalAfterCompleteUpload(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	saved := w.d.Saved()
	out, _ := w.removal()
	must(t, s.WriteJournal(out))
	must(t, w.eng.Publish(w.ctx, out))
	j, err := LoadJournal(w.files)
	must(t, err)
	d, applied := w.restored(saved, j)
	if !applied {
		t.Fatal("journal not applied")
	}
	w.d, w.eng = d, w.open(d)
	s = w.session()
	must(t, s.SettleJournal(w.ctx, j, true))
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("journal left")
	}
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	must(t, w.eng.LoadIdentity(w.ctx, d))
	_, err = w.eng.LoadKeyring(w.ctx, d)
	must(t, err)
}

// TestReanchorPersonalPending (AN-1, AN-2): after the own rotation the personal vault's heads were written by the
// superseded identity; re-anchoring it syncs past the pending anchor and writes an empty head of the new identity.
// A vault without heads needs no empty head.
func TestReanchorPersonalPending(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	empty, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultSecrets, nil)
	must(t, err)
	must(t, s.ReanchorVault(w.ctx, empty))
	if _, ok := w.eng.VaultState(empty).Head(); ok {
		t.Fatal("a head in a vault without items")
	}
	must(t, s.ReanchorVault(w.ctx, w.personal()))
	if _, err := w.eng.SyncVault(w.ctx, w.personal()); err != nil {
		t.Fatalf("personal vault after re-anchoring: %v", err)
	}
}

// TestReanchorPersonalStale (05 §6 step 5, 03 AN-2): a copy of the device writes in the personal vault after the
// device's last sync and before its rotation. That head of the superseded identity follows the position validated
// before the rotation and may be a forgery by the removed authority: the re-anchoring writes no empty head on it (one
// on the accepted head would also collide with it), shows it and re-anchors the other logs.
func TestReanchorPersonalStale(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	ghost, err := account.Restore(w.d.Log(), w.d.Saved(), w.opts())
	must(t, err)
	ge, err := sync.Open(sync.Config{Transport: w.srv.Session(ghost.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x19}, 32), Account: ghost, Holder: ghost.Authority(),
		Server: "https://vault.example.org", Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
	must(t, err)
	must(t, ge.LoadIdentity(w.ctx, ghost))
	_, err = ge.LoadVaultKeys(w.ctx, ghost, w.personal())
	must(t, err)
	_, err = ge.SyncVault(w.ctx, w.personal())
	must(t, err)
	w.putWith(ge, ghost, w.personal(), "late")
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	must(t, s.Reanchor(w.ctx))
	if len(w.notices) != 1 || !strings.Contains(w.notices[0], "personal vault: described") ||
		!strings.Contains(w.notices[0], "not re-anchored") {
		t.Fatalf("notices %v", w.notices)
	}
	if raw, err := w.tr.GetHeads(w.ctx, w.personal(), 0); err != nil || len(raw.Records) != 2 {
		t.Fatalf("%d heads in the personal vault (%v)", len(raw.Records), err)
	}
	if err := w.eng.VaultLog(w.secrets).Pending(); err != nil {
		t.Fatalf("secrets vault not re-anchored: %v", err)
	}
}

// TestCompleteRotationRefused: a device the account log shows as unconfirmed cannot rotate, even if the caller's own
// check let it through (the device's check is the last word, UC-2).
func TestCompleteRotationRefused(t *testing.T) {
	w := newWorld(t)
	saved := w.d.Saved()
	out, _ := w.removal()
	must(t, w.eng.Publish(w.ctx, &account.Output{Account: out.Account[:1]}))
	saved.Status = account.StatusUnconfirmed
	d, _ := w.restored(saved, nil)
	if !d.Log().PendingRotation() {
		t.Fatal("no pending rotation")
	}
	w.d, w.eng = d, w.open(d)
	s := w.session()
	if err := s.CompleteRotation(w.ctx); !errors.Is(err, logs.ErrUnconfirmed) {
		t.Fatalf("rotation of an unconfirmed device: %v", err)
	}
}

// TestMergeHandover (05 §3 step 7, 07 HO-3): the account log, identity and keyring are loaded before the handover is
// merged; a failure of any step stops the merge.
func TestMergeHandover(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	h := w.eng.Handover()
	_, err := s.MergeHandover(w.ctx, h)
	must(t, err)
	for _, m := range []string{"GetLog:account", "GetEnvelopes", "GetLog:vault"} {
		w.tr.fail[m] = errInjected
		if _, err := s.MergeHandover(w.ctx, h); !errors.Is(err, errInjected) {
			t.Fatalf("%s: %v", m, err)
		}
		delete(w.tr.fail, m)
	}
	if _, err := s.MergeHandover(w.ctx, []byte{0xff}); err == nil {
		t.Fatal("a handover that does not decode is merged")
	}
}

// TestReanchorOrgsFirst (03 AN-2, 05 RV-2): the org logs are anchored before the vaults, whose org-owned entries
// reference them (VL-7).
func TestReanchorOrgsFirst(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	var order []string
	orgs, vaults := s.Orgs, s.Vaults
	s.Orgs = func() ([]Org, error) { order = append(order, "orgs"); return orgs() }
	s.Vaults = func() ([]Vault, error) { order = append(order, "vaults"); return vaults() }
	must(t, s.RotateUpload(w.ctx, out, id))
	order = nil
	must(t, s.Reanchor(w.ctx))
	if strings.Join(order, ",") != "orgs,vaults" {
		t.Fatalf("order %v", order)
	}
}

// TestReanchorGoesOn (04 HD-12, OI-308): a vault that fails does not keep the later ones from their anchors, and every
// failure is returned; the end of ctx ends the row.
func TestReanchorGoesOn(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	vaults := []Vault{{ID: logs.ID{1}, Name: "first"}, {ID: w.secrets, Name: "secrets"}, {ID: logs.ID{2}, Name: "last"}}
	ctx, cancel := context.WithCancel(w.ctx)
	s.Vaults = func() ([]Vault, error) { cancel(); return vaults, nil }
	if err := s.Reanchor(ctx); !errors.Is(err, context.Canceled) || s.rotatedByIdentity(w.ctx, w.secrets) {
		t.Fatalf("after the end of ctx: %v", err)
	}
	s.Vaults = func() ([]Vault, error) { return vaults, nil }
	err := s.Reanchor(w.ctx)
	if !errors.Is(err, sync.ErrForbidden) || !strings.Contains(err.Error(), "vault first") ||
		!strings.Contains(err.Error(), "vault last") || strings.Contains(err.Error(), "secrets") {
		t.Fatalf("got %v", err)
	}
	if !s.rotatedByIdentity(w.ctx, w.secrets) {
		t.Fatal("the vault after the failed one keeps its key")
	}
}

// TestReanchorReader (05 §6 step 5, 04 HD-3): in a vault the account only reads, the re-anchoring writes no empty
// head (the server and every verifier would refuse it) and passes; heads the account wrote in an earlier role wait
// for a release by an admin (03 AN-4, OI-297).
func TestReanchorReader(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	rv, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, &w.bobOrg)
	must(t, err)
	_, err = w.bobEng.SyncVault(w.ctx, rv)
	must(t, err)
	w.putWith(w.bobEng, w.bobD, rv, "nur lesen")
	must(t, w.bobEng.Grant(w.ctx, w.bobD, rv, []sync.Share{{Account: w.d.Log().Account(), Role: logs.RoleRead}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, rv)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, rv)
	must(t, err)
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	must(t, s.ReanchorVault(w.ctx, rv))
	if h, _ := w.eng.VaultState(rv).Head(); h.Seq != 0 {
		t.Fatalf("a reader wrote head %d", h.Seq)
	}
}
