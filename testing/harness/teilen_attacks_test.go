package harness_test

// Completion of AP 2.5 (sharing): signer binding (03 SR-5, security review), follow-ups of interrupted operations
// (05 SH-9, OI-45) and owner-only machine vaults (05 MA-6, OI-42).

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// forgedAccount builds a valid account log for an existing account id with keys of the server's choosing and returns
// its encoded entries, its head and the forged identity.
func forgedAccount(t *testing.T, id logs.ID) ([][]byte, logs.LogRef, *crypto.AuthorityKeys) {
	t.Helper()
	idk, dev := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(idk.Bundle()),
			Authority: logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dev.Bundle()),
				Name: bytes.Repeat([]byte{1}, 100), Storage: logs.StorageHardware}, MinVersion: 1}})
	noErr(t, err)
	g = g.Sign(idk, dev)
	return [][]byte{g.Encode()}, g.Ref(), idk
}

// TestRule_SR5_SignerBinding (03 SR-5, security review of AP 2.5): alice makes bob an admin of her org; carol is
// admitted before bob ever signed anything, so her client never validated bob's account log. The server then serves
// carol a forged account log for bob (same id, its own keys) and an org entry signed with it that adds mallory.
// The entry is valid in every other respect (bob is an admin, the forged log is a valid log, the signature verifies
// under the identity it names), so only the binding of bob's log to the genesis kid of his add-member can reject
// it: logs.ErrUnauthorised, and carol's copy keeps the genuine state.
func TestRule_SR5_SignerBinding(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	noErr(t, qerr(alice.e.SetOrgRole(n.ctx, alice.d, f.org.Org, acctOf(bob), logs.OrgAdmin)))
	carol := f.join(t, "carol", alice, alice)
	mallory := n.create("mallory")
	o, err := carol.e.SyncOrg(n.ctx, f.org.Org)
	noErr(t, err)
	if r, _ := o.RoleAt(acctOf(bob), o.Head()); r != logs.OrgAdmin {
		t.Fatalf("bob is %q", r)
	}

	fake, ref, idk := forgedAccount(t, acctOf(bob))
	last, _ := o.Entry(o.Len() - 1)
	prev := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &prev, Type: logs.TypeAddMember,
		Body:    logs.AddMemberBody{Member: mallory.d.Log().Ref(), Role: logs.OrgMember},
		Signers: []logs.Signer{{Account: acctOf(bob), Ref: ref}}})
	noErr(t, err)
	n.srv.Add(
		harness.Serve(harness.Sel{Clients: []string{"carol"}, Op: harness.OpGetLog, Kind: logs.KindAccount, ID: acctOf(bob)}, fake),
		harness.Inject(harness.Sel{Clients: []string{"carol"}, Op: harness.OpGetLog, Kind: logs.KindOrg, ID: f.org.Org}, -1,
			en.Sign(idk).Encode()))
	if _, err := carol.e.SyncOrg(n.ctx, f.org.Org); !errors.Is(err, logs.ErrUnauthorised) {
		t.Fatalf("forged admin log accepted: %v", err)
	}
	n.srv.Reset()
	o, err = carol.e.SyncOrg(n.ctx, f.org.Org)
	noErr(t, err)
	if _, ok := o.Member(acctOf(mallory)); ok {
		t.Fatal("mallory became a member")
	}
}

// failingEnvelopes is a transport whose uploads of TK envelopes to member accounts fail while fail is set.
type failingEnvelopes struct {
	sync.Transport
	fail bool
}

func (f *failingEnvelopes) PutVaultEnvelope(ctx context.Context, v, account logs.ID, seq uint64, payload []byte) (uint64, error) {
	if f.fail {
		return 0, errors.New("envelope upload failed")
	}
	return f.Transport.PutVaultEnvelope(ctx, v, account, seq, payload)
}

// TestRule_SH9_ResumeByValidatedLog (05 SH-9, OI-45): alice's grant to bob landed but its envelope upload failed, so
// the envelope waits as a follow-up. When she resumes, only her validated vault log decides: a server that replaces
// the grant by a forged entry (bad signature) fails the sync (logs.ErrSignature) and a server that withholds the
// grant leaves the follow-up pending; in neither case is it dropped or delivered. Once the server serves the genuine
// log, the very envelope the grant references is delivered and bob reads the vault.
func TestRule_SH9_ResumeByValidatedLog(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	vault, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, nil)
	noErr(t, err)
	writeSecret(t, alice, vault, logs.NewID(), "WIFI", "hunter2")
	ft := &failingEnvelopes{Transport: alice.transport(), fail: true}
	open := func() *sync.Engine {
		e, err := sync.Open(sync.Config{Transport: ft, Store: alice.store, StateKey: bytes.Repeat([]byte{0x17}, 32),
			Account: alice.d, Holder: alice.d.Authority(), Server: origin, Joined: sync.JoinedGenesis,
			Status: sync.StatusConfirmed, Now: func() uint64 { return n.clock }})
		noErr(t, err)
		return e
	}
	e := open()
	alice.e = e
	if err := e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(bob), Role: logs.RoleRead}}); err == nil {
		t.Fatal("grant did not fail")
	}
	ft.fail = false
	e = open() // after a restart: the engine that granted has read its entry back (04 SY-9)
	alice.e = e
	grantSeq := len(n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault})) - 1
	sel := harness.Sel{Clients: []string{"alice"}, Op: harness.OpGetLog, Kind: logs.KindVault, ID: vault}

	// The signature of alice's previous entry: same kid, another message (LV-5).
	before, err := logs.Decode(n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault})[grantSeq-1])
	noErr(t, err)
	n.srv.Add(harness.ReSign(sel, grantSeq, func(en *logs.Entry) *logs.Entry { return en.WithSigs(before.Sigs) }))
	if _, err := e.Resume(n.ctx); !errors.Is(err, logs.ErrSignature) {
		t.Fatalf("forged grant: %v", err)
	}
	n.srv.Reset()
	n.srv.Add(harness.Drop(sel, func(i int, _ []byte) bool { return i == grantSeq }))
	// The envelope waits for its entry. The mirror follows the log that is shown (RV-9): bob has no role in it.
	if done, err := e.Resume(n.ctx); err != nil || done != 1 || len(e.Outbox()) != 1 || n.back.Role(vault, acctOf(bob)) != "" {
		t.Fatalf("withheld grant: %d %v %d", done, err, len(e.Outbox()))
	}
	n.back.SetRole(vault, acctOf(bob), "read") // a server that shows two logs keeps its own mirror
	if _, err := readVault(bob, vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("bob reads before the envelope: %v", err)
	}
	n.srv.Reset()
	if done, err := e.Resume(n.ctx); err != nil || done != 1 {
		t.Fatalf("resume: %d %v", done, err)
	}
	mustRead(t, bob, vault, 1)
}

// TestRule_MA6_OwnerOnlyVaults (05 MA-6, OI-42): the admin's client grants a machine only a vault of its own account
// with no other account principal, and refuses to share a vault a machine reads; a server that serves the machine
// a vault naming another account with a forged log for it is refused (VL-3: the grant names another genesis kid).
func TestRule_MA6_OwnerOnlyVaults(t *testing.T) {
	f := newFamily(t)
	n, owner := f.n, f.alice
	bob := f.join(t, "bob", owner, owner)
	shared := shareWith(t, owner, logs.RoleRead, bob)
	m, err := machine.Init(n.ctx, machine.InitParams{Store: sync.NewMemStore(), Platform: bytes.Repeat([]byte{0x24}, 32),
		Server: origin, Account: acctOf(owner), Trust: crypto.Fingerprint(owner.d.Log().GenesisKid()),
		Now: func() uint64 { return n.clock }, Dial: func(id *machine.Identity) (sync.Transport, error) {
			n.back.RegisterMachine(id.ID(), acctOf(owner))
			return n.srv.Client("machine", id.ID()), nil
		}})
	noErr(t, err)
	req, err := m.Request("web-01")
	noErr(t, err)
	_, _, err = machine.Approve(approveParams(t, owner, shared, req, m))
	if !errors.Is(err, machine.ErrShared) {
		t.Fatalf("machine granted a shared vault: %v", err)
	}

	vault := secretsVault(t, owner)
	writeSecret(t, owner, vault, logs.NewID(), "API_KEY", "v1")
	entry, g, err := machine.Approve(approveParams(t, owner, vault, req, m))
	noErr(t, err)
	noErr(t, owner.e.AppendVault(n.ctx, vault, []*logs.Entry{entry}))
	n.back.SetRole(vault, m.Identity().ID(), memserver.RoleRead)
	noErr(t, m.Accept(g))
	tr := n.srv.Client("machine", m.Identity().ID())
	if _, err := m.Secrets(n.ctx, tr, "prod"); err != nil {
		t.Fatal(err)
	}
	if err := owner.e.Grant(n.ctx, owner.d, vault, []sync.Share{{Account: acctOf(bob), Role: logs.RoleRead}}); !errors.Is(err, sync.ErrMachines) {
		t.Fatalf("shared a vault a machine reads: %v", err)
	}

	// An admin client that does not enforce MA-6 grants bob anyway; the server serves the machine a forged log for
	// bob. The machine refuses the vault.
	vl := owner.e.VaultLog(vault)
	last, _ := vl.Entry(vl.Len() - 1)
	ref := bob.d.Log().Ref()
	n.back.SetRole(vault, acctOf(bob), memserver.RoleRead)
	noErr(t, owner.e.AppendVault(n.ctx, vault, []*logs.Entry{vaultEntryBy(t, vault, last, owner, logs.TypeGrant,
		logs.GrantBody{Principal: logs.Principal{Account: &ref}, Bundle: logs.KeyOf(bob.d.Log().Epoch().Identity),
			Role: logs.RoleRead, Envelope: logs.Hash{1}})}))
	fake, _, _ := forgedAccount(t, acctOf(bob))
	n.srv.Add(harness.Serve(harness.Sel{Clients: []string{"machine"}, Op: harness.OpGetLog, Kind: logs.KindAccount,
		ID: acctOf(bob)}, fake))
	if _, err := m.Secrets(n.ctx, tr, "prod"); !errors.Is(err, logs.ErrUnauthorised) {
		t.Fatalf("machine accepted a forged co-member: %v", err)
	}
}

// approveParams returns the approval of a machine request for a vault of owner (05 §10 step 2).
func approveParams(t *testing.T, owner *device, vault logs.ID, req *machine.Request, m *machine.Machine) machine.ApproveParams {
	t.Helper()
	noErr(t, owner.e.SyncVaultLog(owner.n.ctx, vault))
	vl := owner.e.VaultLog(vault)
	_, err := owner.e.LoadVaultKeys(owner.n.ctx, owner.d, vault)
	noErr(t, err)
	var tks []crypto.Secret
	for ep := uint64(0); ep <= vl.Epoch(); ep++ {
		tk, err := owner.e.Keys().TK([16]byte(vault), ep)
		noErr(t, err)
		tks = append(tks, tk)
	}
	l := owner.d.Log()
	return machine.ApproveParams{Vault: vl, Name: "prod", Identity: owner.d.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.Identity().Fingerprint(),
		TKs: tks, Now: owner.n.clock}
}
