package account

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// AddEmergency adds an emergency authority (spec 12 §2, EA-3, EA-4, 03 AL-13): a fresh 32-byte secret S, the
// authority keys A9(S, id), the binding tag over the genesis entry hash and the entry's position (02 §3.4), the
// parameters, appended by this device
// with the AK envelope to the new authority. It returns S, which the caller splits and seals to the trustees
// (emergency.SealShares) and then wipes, and the authority id. The log checks the parameters on commit.
func (d *Device) AddEmergency(p logs.EmergencyParams) (crypto.Secret, logs.ID, *Output, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, logs.ID{}, nil, err
	}
	l := d.log
	secret, id := randomKey(), logs.NewID()
	g := d.Generation()
	keys := must(crypto.DeriveAuthorityKeysOf(g, secret, id[:]))
	rec := boundRecord{AuthorityRecord: logs.AuthorityRecord{ID: id, Kind: logs.AuthorityEmergency,
		Bundle: logs.KeyOf(keys.Bundle()), Name: encryptName(d.ak, l.Account(), id, l.Epoch().Epoch, "emergency access"),
		Emergency: &p}, kb: bindKeyOf(g, secret, id)}
	out, err := d.addAuthorities([]boundRecord{rec})
	if err != nil {
		return nil, logs.ID{}, nil, err
	}
	return secret, id, out, nil
}

// EmergencyJoin carries what a trustee's client has after the combination (12 EA-25): the account log and the
// envelopes the server served, the emergency authority id and the reconstructed secret.
type EmergencyJoin struct {
	Served    []*logs.Entry
	Envelopes Envelopes
	Authority logs.ID
	Secret    crypto.Secret
}

// JoinEmergency joins a new device with the reconstructed emergency secret (12 EA-25, like 05 §4 with a code): it
// validates the log, requires an active emergency authority whose kid the secret derives (a removed one, the
// owner's veto, is ErrCode like a used code), checks the binding tag (AB-2) before opening any envelope, opens the
// newest AK envelope and appends add-authority for a new device signed by the emergency authority (the activation
// entry, AL-14). The device is unconfirmed (AL-12); CompleteRecovery removes the emergency authority after
// confirmation, as for a used recovery code (RC-K4).
func JoinEmergency(account logs.ID, p EmergencyJoin, o Options) (*Device, *Output, error) {
	if err := o.check(); err != nil {
		return nil, nil, err
	}
	l, err := logs.ReplayAccount(account, p.Served)
	if err != nil {
		return nil, nil, err
	}
	a, ok := l.Authority(p.Authority)
	if !ok {
		return nil, nil, ErrCode
	}
	if a.Kind != logs.AuthorityEmergency {
		return nil, nil, ErrCode
	}
	if a.Removed {
		return nil, nil, ErrCode
	}
	keys, err := crypto.DeriveAuthorityKeysOf(recordGeneration(a), p.Secret, p.Authority[:])
	if err != nil {
		return nil, nil, ErrCode
	}
	if err := checkDerived(l, a, keys, p.Secret); err != nil {
		return nil, nil, err
	}
	d, out, err := join(l, keys, p.Envelopes, JoinedRecovery, o)
	if err != nil {
		return nil, nil, err
	}
	d.recovery, d.recKeys = &a.ID, keys
	return d, out, nil
}
