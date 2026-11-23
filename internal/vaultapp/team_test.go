package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestSSHAgentOrgPolicy (spec/13 PO-2, PO-4): a key of an org vault is loaded with the org's ssh_confirm (the app
// confirms every use anyway), and leaves the agent when the org's policy becomes one this client does not support.
func TestSSHAgentOrgPolicy(t *testing.T) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	org := ref.Org
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &org)
	must(t, err)
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	item := logs.NewID()
	ph.put(v, item, sshPlain("ops", k))
	p := logs.DefaultPolicy()
	p.SSHConfirm = true
	_, err = ph.eng.SetPolicy(ctx, ph.d, org, p)
	must(t, err)

	x := w.desk()
	x.pair()
	_, err = x.b.SyncNow()
	must(t, err)
	must(t, x.b.SetSshKey(itemID(key{vault: v, item: item}), SSHKeySettings{Load: loadAlways}))
	c := x.dial()
	if c.identities() != 1 {
		t.Fatal("org key not loaded")
	}
	got := c.sign(k)
	must(t, x.b.AnswerSshConfirmation(x.dialog().ID, "once"))
	if <-got != 14 {
		t.Fatal("not signed after the confirmation")
	}

	// A policy key this client does not know: the vault is not used and its key leaves the agent.
	o, err := ph.eng.SyncOrg(ctx, org)
	must(t, err)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	l := ph.d.Log()
	s := logs.Signer{Account: l.Account(), Ref: l.Head()}
	raw, err := cbor.Marshal(true)
	must(t, err)
	e, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Type: logs.TypeSetPolicy,
		Body:    logs.SetPolicyBody{Policy: map[string]logs.RawCBOR{"require_idp": raw}, Optional: []string{}},
		Signers: []logs.Signer{s}, Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: 1 << 40}})
	must(t, err)
	e = logs.SignQuorum(e, ph.d.Identity(), s)
	must(t, w.srv.Session(ph.acct()).AppendLog(ctx, o.ID(), sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(),
		Bytes: e.Encode()}))
	_, _ = x.b.SyncNow() // the org vault fails and is left out
	if n := x.dial().identities(); n != 0 {
		t.Fatalf("%d keys after an unsupported policy", n)
	}
}
