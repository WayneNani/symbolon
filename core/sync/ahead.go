package sync

import (
	"context"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
)

// Ahead asks the server in one request for what the next sync of this device is going to ask for (04 SY-11); the sync
// then runs as always, with the same reads and the same checks. end drops the answers that are still held; call it after
// the sync. It fails only if the server cannot be reached.
//
// The plan names only what the sync would name to the server anyway: the own account, and the vaults and orgs of the
// stored state whose logs it read before, not those it only heard of. The logs of other accounts are left to the
// sync, which alone decides whose it needs. A plan that is wrong costs requests and nothing else.
func (e *Engine) Ahead(ctx context.Context) (end func(), err error) {
	return e.together(ctx, e.aheadReads)
}

// together sends the requests of plan in one (04 SY-11, SY-12). plan takes the steps that follow: meanwhile the transport
// only notes them and gives empty answers (plans), so plan must not change the engine. The steps then run as always, with
// every check, and find their answers until end. ErrConflict: the server did none of them.
func (e *Engine) together(ctx context.Context, plan func(context.Context)) (end func(), err error) {
	if e.cfg.Ahead == nil {
		return func() {}, nil
	}
	return e.cfg.Ahead.Ahead(ctx, func(ctx context.Context) {
		t := e.cfg.Transport
		e.cfg.Transport, e.plans = e.cfg.Ahead, true
		defer func() { e.cfg.Transport, e.plans = t, false }()
		plan(ctx)
	})
}

// have returns how many entries of a log this device holds: the next sync of the log asks from there (from).
func (e *Engine) have(id logs.LogID) uint64 {
	switch id.Kind {
	case logs.KindAccount:
		return acknowledged(e.cfg.Account)
	case logs.KindOrg:
		if l, ok := e.orgs[id.ID]; ok {
			return l.Len()
		}
		return 0
	default:
		return e.vault(id.ID).log.Len()
	}
}

// readLog asks for what the next sync of a log asks for.
func (e *Engine) readLog(ctx context.Context, id logs.LogID) {
	_, _ = e.cfg.Transport.GetLog(ctx, id, from(e.have(id)))
}

// readHeads asks for what the next sync of a vault asks for after its log.
func (e *Engine) readHeads(ctx context.Context, vault ID) {
	cur, _ := e.vault(vault).state.Head()
	_, _ = e.cfg.Transport.GetHeads(ctx, vault, cur.Seq)
}

// AheadVaults is Ahead for an operation that first reads vaults together (04 MV-9): their logs, those of the orgs that own
// them, and their heads. Call end right after the sync: an answer that is still held would hide from a later sync what the
// server holds by then.
func (e *Engine) AheadVaults(ctx context.Context, vaults ...ID) (end func(), err error) {
	return e.together(ctx, func(ctx context.Context) {
		for _, v := range vaults {
			e.readLog(ctx, vaultLog(v))
			if org := e.vault(v).log.Owner().Org; org != nil {
				e.readLog(ctx, orgLog(org.Org))
			}
			e.readHeads(ctx, v)
		}
	})
}

// aheadReads asks for everything; the answers come later, so nothing here looks at results.
func (e *Engine) aheadReads(ctx context.Context) {
	t := e.cfg.Transport
	e.readLog(ctx, accountLog(e.ownAccount()))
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
		marks := e.st.Logs.Orgs
		if c.Log.Kind == logs.KindVault {
			marks = e.st.Logs.Vaults
		} else if c.Log.Kind != logs.KindOrg {
			continue
		}
		e.readLog(ctx, c.Log)
		if mark, _ := lookup(marks, id[:], hwmKey); short(e.have(c.Log), mark.HWM) {
			_, _ = t.GetLog(ctx, c.Log, mark.HWM.Seq) // after a start: from the genesis first, and from the mark when it is read again
		}
		if c.Log.Kind == logs.KindVault {
			e.readHeads(ctx, id)
			if id != e.personalVault() && !e.keys.complete(e.vault(id).log) { // openKeys
				_, _ = t.GetVaultEnvelopes(ctx, id, 0)
			}
		}
	}
}
