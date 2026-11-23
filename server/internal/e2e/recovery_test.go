package e2e_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestRecoveryReanchorsOrg (OI-83, 03 AN-2, 05 §4 step 9) over TLS and Postgres: alice owns an org that admitted bob
// (an entry after the genesis signed by her identity) and loses every device. A fresh device recovers with a code
// and is confirmed by the authority history (CF-5); it pins the org from the OrgRef its account recorded, syncs the
// org log before the recovery rotation and anchors it after the rotation; bob's copy accepts the anchor.
func TestRecoveryReanchorsOrg(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	a, b := w.newAccount("alice"), w.newAccount("bob")
	codes, rc, err := a.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, a.e.Publish(ctx, rc))
	ref, err := a.e.CreateOrg(ctx, a.d)
	ok(t, err)
	w.join(a, b, ref.Org)

	mat, err := w.cl.Anonymous().FetchRecovery(ctx, "alice")
	ok(t, err)
	served := make([]*logs.Entry, 0, len(mat.Entries))
	for _, raw := range mat.Entries {
		en, err := logs.Decode(raw)
		ok(t, err)
		served = append(served, en)
	}
	envs := account.Envelopes{}
	for _, env := range mat.Envelopes {
		envs[account.EnvelopeKey{Entry: served[*env.LogSeq].Hash(), Recipient: crypto.Kid(env.Recipient)}] = env.Payload
	}
	dR, ro, err := account.Recover(mat.Account, account.RecoveryParams{Served: served, Envelopes: envs, Code: codes[0]},
		opts("new laptop"))
	ok(t, err)
	rid, rkeys := recoveryAuthority(t, dR.Log(), codes[0])
	sR, err := w.cl.SignIn(ctx, mat.Account, rid, rkeys)
	ok(t, err)
	r := w.device(dR, sR, sync.JoinedRecovery, sync.StatusUnconfirmed)
	ok(t, r.e.Publish(ctx, ro))
	_, err = r.e.LoadKeyring(ctx, dR)
	ok(t, err)
	ok(t, dR.ConfirmByHistory(dR.Log().Head()))

	// The pre-rotation sync of the org log from the recorded pin, the rotation, the anchor.
	ok(t, r.e.PinOrg(ctx, ref))
	_, err = r.e.SyncOrg(ctx, ref.Org)
	ok(t, err)
	ok(t, r.e.SyncVaultLog(ctx, r.vault))
	co, err := dR.CompleteRecovery(r.e.VaultLog(r.vault))
	ok(t, err)
	ok(t, r.e.Publish(ctx, co))
	_, err = r.e.LoadKeyring(ctx, dR)
	ok(t, err)
	ok(t, r.e.AnchorOrg(ctx, dR, ref.Org))

	o, err := b.e.SyncOrg(ctx, ref.Org)
	ok(t, err)
	last, _ := o.Entry(o.Len() - 1)
	if last.Type != logs.TypeAnchor || last.Sigs[0].Kid != dR.Identity().Kid() {
		t.Fatalf("last org entry %s, want the anchor by the new identity", last.Type)
	}
}
