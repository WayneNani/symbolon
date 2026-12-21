package emergency

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func opts() account.Options {
	return account.Options{Platform: bytes.Repeat([]byte{7}, 32), Storage: logs.StorageHardware, Name: "x",
		Now: func() uint64 { return 1700000000 }, Generation: testGeneration}
}

// party is an account with one device.
type party struct {
	d       *account.Device
	entries []*logs.Entry
	vault   []*logs.Entry
	envs    account.Envelopes
}

func newParty(t *testing.T) *party {
	t.Helper()
	d, out, err := account.Create(opts())
	if err != nil {
		t.Fatal(err)
	}
	p := &party{d: d, envs: account.Envelopes{}}
	p.store(out)
	return p
}

func (p *party) store(out *account.Output) {
	p.entries = append(p.entries, out.Account...)
	p.vault = append(p.vault, out.Vault...)
	out.AddTo(p.envs)
}

// veto removes the emergency authority and rotates (EA-21).
func (p *party) veto(t *testing.T, id logs.ID) {
	t.Helper()
	p.rotate(t, logs.ReasonRemoval, id)
}

// rotate removes the given authorities and rotates the account (05 §6): a new identity supersedes the current one.
func (p *party) rotate(t *testing.T, reason string, remove ...logs.ID) {
	t.Helper()
	l := p.log(t)
	dir := logs.NewDirectory()
	ok(t, dir.AddAccount(l))
	pv, _ := l.PersonalVault()
	v, err := logs.ReplayVault(pv, dir, p.vault)
	ok(t, err)
	out, err := p.d.RemoveAndRotate(reason, v, remove...)
	ok(t, err)
	p.store(out)
}

func (p *party) log(t *testing.T) *logs.AccountLog {
	t.Helper()
	l, err := logs.ReplayAccount(p.d.Log().Account(), p.entries)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (p *party) ref() logs.AccountRef { return p.d.Log().Ref() }

func (p *party) ids() []*crypto.AuthorityKeys { return []*crypto.AuthorityKeys{p.d.Identity()} }

// scene: an owner with an emergency authority for k of the trustees (sorted by account id), and the share
// envelopes sealed to them.
type scene struct {
	owner    *party
	trustees []*party
	id       logs.ID
	secret   crypto.Secret
	shares   []ShareEnvelope
	params   logs.EmergencyParams
}

func newScene(t *testing.T, k uint64, n int) *scene {
	t.Helper()
	s := &scene{owner: newParty(t)}
	for range n {
		s.trustees = append(s.trustees, newParty(t))
	}
	slices.SortFunc(s.trustees, func(a, b *party) int {
		x, y := a.ref().Account, b.ref().Account
		return bytes.Compare(x[:], y[:])
	})
	s.params = logs.EmergencyParams{Threshold: k, Wait: logs.MinEmergencyWait}
	var ts []Trustee
	for _, tr := range s.trustees {
		s.params.Trustees = append(s.params.Trustees, tr.ref())
		ts = append(ts, Trustee{Ref: tr.ref(), Identity: tr.d.Identity().Bundle()})
	}
	secret, id, out, err := s.owner.d.AddEmergency(s.params)
	if err != nil {
		t.Fatal(err)
	}
	s.owner.store(out)
	s.id, s.secret = id, secret
	s.shares, err = SealShares(s.owner.d.Identity(), s.owner.log(t), id, secret, ts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// share opens trustee i's share.
func (s *scene) share(t *testing.T, i int) Share {
	t.Helper()
	sh, err := OpenShare(s.trustees[i].ids(), s.owner.log(t), s.id, s.trustees[i].ref(), s.shares[i].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

// request makes trustee i request activation.
func (s *scene) request(t *testing.T, i int) (*Request, []byte) {
	t.Helper()
	tr := s.trustees[i]
	r, wire, err := NewRequest(tr.d.Identity(), tr.ref(), tr.d.Log().Head(), s.owner.log(t), s.id, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	return r, wire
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
