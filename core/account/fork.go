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
	ak, err := openLatest(branch, rk, p.Envelopes)
	if err != nil {
		return nil, err
	}
	oldLog, oldAK := d.log, d.ak
	d.log, d.ak = branch, ak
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
	for _, id := range p.Remove {
		b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: id}, d.keys)
	}
	out, err := d.rotate(b, logs.ReasonFork, p.Personal)
	if err != nil {
		d.log, d.ak = oldLog, oldAK
		return nil, err
	}
	out.Envelopes = append(envs, out.Envelopes...)
	d.forked = false
	return out, nil
}
