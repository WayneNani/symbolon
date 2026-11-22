package account

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// ResolveParams describes a fork resolution (05 §5).
type ResolveParams struct {
	Keep      []*logs.Entry // the branch to keep, from genesis
	Abandon   logs.LogRef   // the other branch's entry at the first differing seq
	Code      string        // a recovery code active on Keep and at the fork point (AL-9)
	Envelopes Envelopes     // AK envelopes of Keep
	Remove    []logs.ID     // authorities that signed entries of the abandoned branch (confirmed by the user)
	Personal  *logs.VaultLog
}

// ResolveFork resolves an account-log fork with a recovery code (05 §5 steps 2–4, FR-4, AL-9): on the kept branch
// the recovery authority adds this device if it is not an active device there, appends resolve-fork, then this
// device removes the listed authorities and rotates (reason "fork"). Writes are possible again afterwards.
func (d *Device) ResolveFork(p ResolveParams) (*Output, error) {
	if d.status != StatusConfirmed {
		return nil, logs.ErrUnconfirmed
	}
	code, err := crypto.ParseCode(p.Code)
	if err != nil {
		return nil, wrapErr(ErrCode, err)
	}
	branch, err := logs.ReplayAccount(d.log.Account(), p.Keep)
	if err != nil {
		return nil, err
	}
	_, rk, err := findRecovery(branch, code)
	if err != nil {
		return nil, err
	}
	ak, epoch, err := openLatest(branch, rk, p.Envelopes)
	if err != nil {
		return nil, err
	}
	if err := checkPersonal(branch, p.Personal, 0); err != nil {
		return nil, err
	}
	// Until the server acknowledges the resolution, Discard returns to the forked state as it is now (05 §18).
	oldLog, oldAK, oldEpoch, oldAcked, oldBase := d.log, d.ak, d.akEpoch, d.acked, d.base
	nb := d.snap()
	if oldBase != nil {
		nb = new(snapshot)
		*nb = *oldBase
	}
	nb.wholesale = true
	d.base = nb
	for _, k := range oldLog.RemovedKids() {
		d.distrust[k] = true // removed on the branch this device leaves: never sealed an AK again
	}
	d.log, d.ak, d.akEpoch, d.acked = branch, ak, epoch, branch.Len()
	b := newBuilder(branch, d.opts.now())
	var envs []Envelope
	if _, ok := branch.ActiveByKid(d.Kid()); !ok {
		rec := logs.AuthorityRecord{
			ID: d.authority, Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(d.keys.Bundle()),
			Name:    encryptName(ak, branch.Account(), d.authority, branch.Epoch().Epoch, d.opts.Name),
			Storage: d.opts.Storage,
		}
		e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, rk)
		envs = append(envs, sealAK(branch.Account(), rk, d.keys.Bundle(), e.Hash(), nil, logs.AKPayload{AK: ak}))
	}
	b.add(logs.TypeResolveFork, logs.ResolveForkBody{Abandoned: p.Abandon}, rk)
	// The recovery authority signs the removals: it is active on every branch that accepts this resolution (FR-5
	// requires removals of authorities active there to be signed by an authority active there).
	for _, id := range p.Remove {
		b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: id}, rk)
	}
	out, err := d.rotate(b, logs.ReasonFork, p.Personal)
	if err != nil {
		d.log, d.ak, d.akEpoch, d.acked, d.base = oldLog, oldAK, oldEpoch, oldAcked, oldBase
		return nil, err
	}
	out.Envelopes = append(envs, out.Envelopes...)
	d.forked = false
	return out, nil
}
