package sync_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// recoverByHistory joins a fresh holder to x's account with a recovery code (05 §4 steps 1–7) and confirms it by
// the authority history (CF-5): a holder without a handover, so without org pins and org-log positions.
func recoverByHistory(t *testing.T, x *dev, code string) *dev {
	t.Helper()
	w := x.w
	acct := x.d.Log().Account()
	tr := w.srv.Session(acct)
	raw, err := tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	ok(t, err)
	served := make([]*logs.Entry, 0, len(raw))
	for _, b := range raw {
		en, err := logs.Decode(b)
		ok(t, err)
		served = append(served, en)
	}
	envs := account.Envelopes{}
	for _, a := range x.d.Log().Authorities() {
		if a.Kind != logs.AuthorityRecovery {
			continue
		}
		kid := a.Kid()
		got, err := tr.GetEnvelopes(w.ctx, kid[:], 0)
		ok(t, err)
		for _, env := range got {
			envs[account.EnvelopeKey{Entry: served[*env.LogSeq].Hash(), Recipient: kid}] = env.Payload
		}
	}
	d, out, err := account.Recover(acct, account.RecoveryParams{Served: served, Envelopes: envs, Code: code},
		opts("recovered"))
	ok(t, err)
	r := w.device(d, tr, sync.JoinedRecovery)
	ok(t, r.e.Publish(w.ctx, out))
	_, err = r.e.LoadKeyring(w.ctx, d)
	ok(t, err)
	ok(t, d.ConfirmByHistory(d.Log().Head()))
	return r
}

// completeRecovery removes the used code and rotates (05 §4 step 9).
func completeRecovery(t *testing.T, r *dev) {
	t.Helper()
	ok(t, r.e.SyncVaultLog(r.w.ctx, r.vault))
	out, err := r.d.CompleteRecovery(r.e.VaultLog(r.vault))
	ok(t, err)
	ok(t, r.e.Publish(r.w.ctx, out))
	_, err = r.e.LoadKeyring(r.w.ctx, r.d)
	ok(t, err)
}

// recoveryFam is alice's org with bob admitted (an org entry after the genesis, signed by alice's identity) and
// alice's recovery codes.
func recoveryFam(t *testing.T) (*fam, *dev, []string) {
	t.Helper()
	f := newFam(t)
	codes, out, err := f.a.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, f.a.e.Publish(f.w.ctx, out))
	b := f.join(t, "bob")
	return f, b, codes
}

// TestReanchorAfterRecovery (OI-83, 03 AN-2, 05 §4 step 9): a holder that joined with a recovery code and was
// confirmed by history has no position for the org logs of its account. It pins them from the own records
// (PinOrg) and syncs them before the recovery rotation; that sync is the position validated before the rotation,
// so the org is anchored after it, also when the anchoring is interrupted and resumed (RV-2a). An entry of the
// superseded identity after that position still stops the anchoring (logs.ErrStaleIdentity).
func TestReanchorAfterRecovery(t *testing.T) {
	f, b, codes := recoveryFam(t)
	w, a := f.w, f.a
	org := f.org.Org
	r := recoverByHistory(t, a, codes[0])
	_, err := r.e.SyncOrg(w.ctx, org)
	want(t, err, logs.ErrUnauthorised) // not pinned on this holder (PN-4)
	if _, pinned := r.e.OrgPin(org); pinned {
		t.Fatal("pinned without PinOrg")
	}
	ok(t, r.e.PinOrg(w.ctx, f.org))
	ok(t, r.e.PinOrg(w.ctx, f.org)) // pinned already: unchanged
	want(t, r.e.PinOrg(w.ctx, logs.OrgRef{Org: org, Genesis: logs.Hash{1}}), crypto.ErrKeyChanged)
	if p, _ := r.e.OrgPin(org); p.Org != f.org || p.State != sync.PinTOFU {
		t.Fatalf("pin %+v", p)
	}
	_, err = r.e.SyncOrg(w.ctx, org) // the pre-rotation sync (05 §6 step 1)
	ok(t, err)
	completeRecovery(t, r)

	// The anchor's upload fails; a later run finds the log waiting for the own anchor and completes it (RV-2a).
	r.withFaults(failOn("AppendLog", org))
	want(t, r.e.AnchorOrg(w.ctx, r.d, org), errBoom)
	r.reopen()
	_, err = r.e.SyncOrg(w.ctx, org)
	want(t, err, logs.ErrAnchorPending)
	ok(t, r.e.AnchorOrg(w.ctx, r.d, org))
	_, err = r.e.SyncOrg(w.ctx, org)
	ok(t, err)
	_, err = b.e.SyncOrg(w.ctx, org)
	ok(t, err)
}

// TestReanchorAfterRecoveryStale: without a position for the org log the recovered holder anchors nothing (every
// entry of the superseded identity after the genesis may be forged, AN-2); with the position of its pre-rotation
// sync, an entry signed with the superseded identity after it stops the anchoring.
func TestReanchorAfterRecoveryStale(t *testing.T) {
	f, _, codes := recoveryFam(t)
	w, a := f.w, f.a
	org := f.org.Org

	// No position: the holder did not sync the org before the rotation.
	r := recoverByHistory(t, a, codes[0])
	ok(t, r.e.PinOrg(w.ctx, f.org))
	completeRecovery(t, r)
	want(t, r.e.AnchorOrg(w.ctx, r.d, org), logs.ErrStaleIdentity)

	// A second recovery after a pre-rotation sync, then an entry by the old identity (the removed authority).
	f, _, codes = recoveryFam(t)
	w, a, org = f.w, f.a, f.org.Org
	oldID, oldRef := a.d.Identity(), a.d.Log().Head()
	r = recoverByHistory(t, a, codes[0])
	ok(t, r.e.PinOrg(w.ctx, f.org))
	_, err := r.e.SyncOrg(w.ctx, org)
	ok(t, err)
	completeRecovery(t, r)
	o, _ := r.e.Org(org)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	stale, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: logs.TypeAnchor,
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: acct(a), Ref: oldRef}}})
	ok(t, err)
	stale = stale.Sign(oldID)
	ok(t, a.tr.AppendLog(w.ctx, stale.Log, sync.Append{Seq: stale.Seq, Prev: stale.Prev, Hash: stale.Hash(),
		Bytes: stale.Encode()}))
	want(t, r.e.AnchorOrg(w.ctx, r.d, org), logs.ErrStaleIdentity)
}
