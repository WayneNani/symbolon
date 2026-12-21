package access

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

const t0 = 1700000000

func opts() account.Options {
	return account.Options{Platform: bytes.Repeat([]byte{7}, 32), Storage: logs.StorageHardware, Name: "x",
		Now: func() uint64 { return t0 }, Generation: testGeneration}
}

// party is an account with one device.
type party struct {
	d       *account.Device
	entries []*logs.Entry
}

func newParty(t *testing.T) *party {
	t.Helper()
	d, out, err := account.Create(opts())
	if err != nil {
		t.Fatal(err)
	}
	return &party{d: d, entries: out.Account}
}

func (p *party) log(t *testing.T) *logs.AccountLog {
	t.Helper()
	l, err := logs.ReplayAccount(p.d.Log().Account(), p.entries)
	ok(t, err)
	return l
}

func (p *party) ref() logs.AccountRef { return p.d.Log().Ref() }
func (p *party) id() logs.ID          { return p.d.Log().Account() }

// scene: an org owned by alice with members bob and carol (eve is no member), and an org-owned vault created by
// alice.
type scene struct {
	t                     *testing.T
	alice, bob, carol, ev *party
	dir                   *logs.Directory
	org, vault            []*logs.Entry
	orgID, vaultID        logs.ID
	now                   uint64 // the time of new entries
}

func newScene(t *testing.T) *scene {
	t.Helper()
	s := &scene{t: t, alice: newParty(t), bob: newParty(t), carol: newParty(t), ev: newParty(t),
		dir: logs.NewDirectory(), orgID: logs.ID{0x0a}, vaultID: logs.ID{0x0b}, now: t0}
	for _, p := range []*party{s.alice, s.bob, s.carol, s.ev} {
		ok(t, s.dir.AddAccount(p.log(t)))
	}
	s.org = append(s.org, s.entry(&s.org, logs.LogID{Kind: logs.KindOrg, ID: s.orgID}, logs.TypeGenesis,
		logs.OrgGenesisBody{Org: s.orgID, Owner: s.alice.ref(), Threshold: 1}, nil))
	for _, p := range []*party{s.bob, s.carol} {
		s.org = append(s.org, s.entry(&s.org, logs.LogID{Kind: logs.KindOrg, ID: s.orgID}, logs.TypeAddMember,
			logs.AddMemberBody{Member: p.ref(), Role: logs.OrgMember}, nil))
	}
	o := s.orgLog()
	ok(t, s.dir.AddOrg(o))
	or := o.Ref()
	s.addVault(logs.TypeGenesis, logs.VaultGenesisBody{Vault: s.vaultID, Owner: logs.Owner{Org: &or},
		Kind: logs.VaultShared, TKCommit: logs.TKCommit(s.vaultID, 0, bytes.Repeat([]byte{1}, 32))})
	return s
}

// entry builds the next entry of a log signed by alice at her head, at time s.now.
func (s *scene) entry(list *[]*logs.Entry, log logs.LogID, typ string, body any, orgRef *logs.LogRef) *logs.Entry {
	s.t.Helper()
	var prev *logs.Hash
	if n := len(*list); n > 0 {
		h := (*list)[n-1].Hash()
		prev = &h
	}
	e, err := logs.NewEntry(logs.Draft{Log: log, Seq: uint64(len(*list)), Prev: prev, Time: s.now, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: s.alice.id(), Ref: s.alice.d.Log().Head()}}, OrgRef: orgRef})
	ok(s.t, err)
	return e.Sign(s.alice.d.Identity())
}

func (s *scene) orgLog() *logs.OrgLog {
	s.t.Helper()
	o, err := logs.ReplayOrg(s.orgID, s.dir, s.org)
	ok(s.t, err)
	return o
}

// addVault appends an entry of alice to the vault log.
func (s *scene) addVault(typ string, body any) *logs.Entry {
	s.t.Helper()
	head := s.orgLog().Head()
	e := s.entry(&s.vault, logs.LogID{Kind: logs.KindVault, ID: s.vaultID}, typ, body, &head)
	s.vault = append(s.vault, e)
	return e
}

func (s *scene) vaultLog() *logs.VaultLog {
	s.t.Helper()
	v, err := logs.ReplayVault(s.vaultID, s.dir, s.vault)
	ok(s.t, err)
	return v
}

// grant grants p a role in the vault (epoch 0), optionally naming a request.
func (s *scene) grant(p *party, role logs.Role, until uint64, request *logs.Hash) {
	ref := p.ref()
	s.addVault(logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &ref},
		Bundle: logs.KeyOf(p.d.Identity().Bundle()), Role: role, Epoch: 0, Envelope: logs.Hash{9}, Until: until,
		Request: request})
}

// setup designates p as a break-glass responder.
func (s *scene) setup(p *party, role logs.Role, wait uint64) *logs.Entry {
	return s.addVault(logs.TypeBreakGlass, logs.BreakGlassBody{Responder: p.ref(), Role: role, Wait: wait,
		Duration: 3600})
}

// request makes p request access.
func (s *scene) request(t *testing.T, p *party, mode string, role logs.Role, until uint64) (*Request, []byte) {
	t.Helper()
	r, w, err := NewRequest(p.d.Identity(), p.ref(), p.d.Log().Head(), Params{Vault: s.vaultID, Mode: mode, Role: role,
		Until: until, Reason: "on call"}, t0)
	ok(t, err)
	return r, w
}

// resign encodes r and signs it with keys.
func resign(t *testing.T, r *Request, keys *crypto.AuthorityKeys) []byte {
	t.Helper()
	enc := mustCBOR(r)
	sig, err := keys.Sign(labelRequest, enc)
	ok(t, err)
	return mustCBOR(wire{Request: enc, Sig: sig.Bytes()})
}

func is(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
