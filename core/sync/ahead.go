package sync

import (
	"context"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
)

// Ahead asks the server in one request for what the next sync of this device is going to ask for (04 SY-11); the sync
// then runs as always, with the same reads and the same checks. end drops the answers that are still held; call it after
// the sync. It does nothing with a transport that cannot do that, and fails only if the server cannot be reached.
//
// The plan names only what the sync would name to the server anyway: the own account, and the vaults and orgs of the
// stored state whose logs it read before, not those it only heard of. The logs of other accounts are left to the
// sync, which alone decides whose it needs. A plan that is wrong costs requests and nothing else.
func (e *Engine) Ahead(ctx context.Context, t Transport) (end func(), err error) {
	a, ok := t.(AheadTransport)
	if !ok {
		return func() {}, nil
	}
	return a.Ahead(ctx, func(ctx context.Context) { e.aheadReads(ctx, t) })
}

// aheadReads asks t for everything; the answers come later, so nothing here looks at results.
func (e *Engine) aheadReads(ctx context.Context, t Transport) {
	log := func(id logs.LogID, have uint64, mark LogRef) {
		_, _ = t.GetLog(ctx, id, from(have))
		if short(have, mark) { // after a start: from the genesis first, and from the mark when it is read again
			_, _ = t.GetLog(ctx, id, mark.Seq)
		}
	}
	log(accountLog(e.ownAccount()), acknowledged(e.cfg.Account), LogRef{})
	_, _ = t.GetEnvelopes(ctx, WrapRecipient(account.BlobIdentity), 0)
	if d, ok := e.cfg.Account.(*account.Device); ok && d.AKEpoch() > 0 { // LoadAKChain
		_, _ = t.GetEnvelopes(ctx, WrapRecipient(account.BlobAKPrev), 0)
	}
	_, _ = t.GetEnvelopes(ctx, WrapRecipient(account.BlobKeyring), 0)
	if r, ok := t.(RegistrationTransport); ok {
		_, _ = r.ListAuthorities(ctx)
	}
	if r, ok := t.(EmergencyTransport); ok {
		_, _ = r.ListEmergencyRequests(ctx)
	}
	_, _ = t.ListVaults(ctx)
	_, _ = t.GetGossip(ctx)
	for _, c := range e.st.Copies { // the logs this device read (07 CS-16), not every mark: some are only reported (floor)
		id := c.Log.ID
		if c.Log.Kind == logs.KindOrg {
			have := uint64(0)
			if l, ok := e.orgs[id]; ok {
				have = l.Len()
			}
			mark, _ := lookup(e.st.Logs.Orgs, id[:], hwmKey)
			log(c.Log, have, mark.HWM)
		}
		if c.Log.Kind == logs.KindVault {
			v := e.vault(id)
			mark, _ := lookup(e.st.Logs.Vaults, id[:], hwmKey)
			log(c.Log, v.log.Len(), mark.HWM)
			cur, _ := v.state.Head()
			_, _ = t.GetHeads(ctx, id, cur.Seq)
			if id != e.personalVault() && !e.keys.complete(v.log) { // openKeys
				_, _ = t.GetVaultEnvelopes(ctx, id, 0)
			}
		}
	}
}
