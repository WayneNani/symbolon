package account

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// PasskeyUnlock carries what a fresh client has when it unlocks with a PRF passkey (05 §2): the account log and
// envelopes the server served, the authority id the server listed for the credential, and the PRF output.
type PasskeyUnlock struct {
	Served    []*logs.Entry
	Envelopes Envelopes
	Authority logs.ID
	PRF       crypto.Secret
}

// UnlockWithPasskey joins a new device through a PRF passkey (05 §2): it validates the log, derives the passkey
// authority and requires the recorded kid (PK-4) and binding tag (AB-2) before opening any envelope, opens the AK
// envelope of the newest entry that addressed the passkey (AK-3) and appends add-authority for a new device
// authority signed by the passkey. The device is unconfirmed (AL-12, UC-1) until head confirmation.
func UnlockWithPasskey(account logs.ID, u PasskeyUnlock, o Options) (*Device, *Output, error) {
	if err := o.check(); err != nil {
		return nil, nil, err
	}
	l, err := logs.ReplayAccount(account, u.Served)
	if err != nil {
		return nil, nil, err
	}
	keys, err := passkeyKeys(l, u.Authority, u.PRF)
	if err != nil {
		return nil, nil, err
	}
	return join(l, keys, u.Envelopes, JoinedPasskey, o)
}

// CheckPasskey checks that prf derives the active passkey authority id of the validated log l (PK-4, AB-2): a
// device that finds a key holding the credential of that authority uses the key's other output only after this
// (07 KS-13b). Any mismatch is logs.ErrBinding.
func CheckPasskey(l *logs.AccountLog, id logs.ID, prf crypto.Secret) error {
	_, err := passkeyKeys(l, id, prf)
	return err
}

// passkeyKeys derives the keys of passkey authority id from prf and checks them against l (PK-4, AB-2).
func passkeyKeys(l *logs.AccountLog, id logs.ID, prf crypto.Secret) (*crypto.AuthorityKeys, error) {
	a, ok := l.Authority(id)
	if !ok {
		return nil, logs.ErrBinding
	}
	if a.Kind != logs.AuthorityPasskey {
		return nil, logs.ErrBinding
	}
	keys, err := crypto.DeriveAuthorityKeysOf(recordGeneration(a), prf, id[:])
	if err != nil {
		return nil, err
	}
	if err := checkDerived(l, a, keys, prf); err != nil {
		return nil, err
	}
	return keys, nil
}

// checkDerived checks PK-4 (the derived bundle has the recorded kid, the authority is active) and AB-2 (the
// binding tag matches the presented account, genesis and the position the record was added at).
func checkDerived(l *logs.AccountLog, a *logs.Authority, keys *crypto.AuthorityKeys, secret crypto.Secret) error {
	if keys.Kid() != a.Kid() {
		return logs.ErrBinding
	}
	if a.Removed {
		return logs.ErrBinding
	}
	kb := bindKeyOf(recordGeneration(a), secret, a.ID)
	defer kb.Wipe()
	msg := mustCBOR(bindMsg{l.Account(), l.GenesisHash(), a.ID, a.Kind, a.AddedAt})
	if crypto.VerifyMAC(kb, bindLabel, msg, a.Bind[:]) != nil { // constant time (01 §2)
		return logs.ErrBinding
	}
	return nil
}

// join opens the newest AK envelope of an authority and adds a new, unconfirmed device signed by that authority.
func join(l *logs.AccountLog, by *crypto.AuthorityKeys, envs Envelopes, joined Joined, o Options) (*Device, *Output,
	error) {
	ak, epoch, err := openLatest(l, by, envs)
	if err != nil {
		return nil, nil, err
	}
	d := newDevice(l, must(crypto.GenerateAuthorityKeysOf(accountGeneration(l))), o.authority(), ak, epoch,
		StatusUnconfirmed, joined, o)
	out, err := d.addSelf(by)
	if err != nil {
		return nil, nil, err
	}
	return d, out, nil
}

// openLatest opens the AK envelope of the newest entry that addressed the authority (AK-3), checks ak_commit and
// returns the AK with its epoch. Passkey and recovery authorities cannot rotate, so that is the current epoch.
func openLatest(l *logs.AccountLog, by *crypto.AuthorityKeys, envs Envelopes) (crypto.Secret, uint64, error) {
	dl, _ := l.LatestAKDelivery(by.Kid()) // passkey and recovery authorities always have one; else OpenAK fails
	ak, _, err := l.OpenAK(by, dl.Entry.Hash, nil, envs[EnvelopeKey{Entry: dl.Entry.Hash, Recipient: by.Kid()}])
	if err != nil {
		return nil, 0, err
	}
	return ak, dl.Epoch, nil
}

// addSelf appends add-authority for the device, signed by the authority by, with the AK envelope by → device.
// Unconfirmed devices may append exactly this entry (AL-12).
func (d *Device) addSelf(by *crypto.AuthorityKeys) (*Output, error) {
	l := d.log
	rec := logs.AuthorityRecord{
		ID: d.authority, Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(d.keys.Bundle()),
		Name: encryptName(d.ak, l.Account(), d.authority, l.Epoch().Epoch, d.opts.Name), Storage: d.opts.Storage,
	}
	b := newBuilder(l, d.opts.now())
	e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, by)
	if err := d.commit(b.out); err != nil {
		return nil, err
	}
	env := sealAK(l.Account(), by, d.keys.Bundle(), e.Hash(), nil, logs.AKPayload{AK: d.ak})
	return &Output{Account: b.out, Envelopes: []Envelope{env}, Local: d.local()}, nil
}

// RecoveryParams carries what a fresh client has when it recovers with a code (05 §4).
type RecoveryParams struct {
	Served    []*logs.Entry
	Envelopes Envelopes
	Code      string
}

// Recover joins a new device with a recovery code (05 §4 steps 1–7): it parses the code (CD-1…CD-4), validates the
// log, finds the active recovery authority the code derives (RC-K1, at most one derivation per recovery
// authority), checks the binding tag (AB-2) before opening any envelope, opens the newest AK envelope and appends
// add-authority for a new device signed by the recovery authority. The device is unconfirmed; CompleteRecovery
// removes the used code after confirmation (UC-4).
func Recover(account logs.ID, p RecoveryParams, o Options) (*Device, *Output, error) {
	if err := o.check(); err != nil {
		return nil, nil, err
	}
	code, err := crypto.ParseCode(p.Code)
	if err != nil {
		return nil, nil, wrapErr(ErrCode, err)
	}
	l, err := logs.ReplayAccount(account, p.Served)
	if err != nil {
		return nil, nil, err
	}
	a, keys, err := findRecovery(l, code)
	if err != nil {
		return nil, nil, err
	}
	d, out, err := join(l, keys, p.Envelopes, JoinedRecovery, o)
	if err != nil {
		return nil, nil, err
	}
	d.recovery, d.recKeys = &a.ID, keys
	return d, out, nil
}

// findRecovery derives the code against every active recovery authority and checks the match (RC-K1, AB-2). A code
// of a removed authority (used or replaced, RC-K4) is ErrCode, like a code of no authority; removed authorities are
// skipped before any derivation, so the work stays within RC-K2 however often the codes were replaced.
func findRecovery(l *logs.AccountLog, code crypto.Secret) (*logs.Authority, *crypto.AuthorityKeys, error) {
	for _, a := range l.Authorities() {
		if a.Kind != logs.AuthorityRecovery {
			continue
		}
		if a.Removed {
			continue
		}
		keys := must(crypto.DeriveAuthorityKeysOf(recordGeneration(a), code, a.ID[:]))
		if keys.Kid() != a.Kid() {
			keys.Wipe()
			continue
		}
		if err := checkDerived(l, a, keys, code); err != nil {
			return nil, nil, err
		}
		return a, keys, nil
	}
	return nil, nil, ErrCode
}

// CompleteRecovery finishes a recovery after head confirmation (05 §4 step 9, UC-4): it removes the used recovery
// authority and the authorities marked as lost and rotates (reason "recovery"). If the log shows the used authority
// removed already (an interrupted completion whose remove-authority entry reached the server, 05 §18), it is not
// removed twice (AL-4); the rotation still follows.
func (d *Device) CompleteRecovery(personal *logs.VaultLog, lost ...logs.ID) (*Output, error) {
	if d.recovery == nil {
		return nil, ErrState
	}
	remove := append([]logs.ID{*d.recovery}, lost...)
	if removedIn(d.log, *d.recovery) {
		remove = lost
	}
	out, err := d.RemoveAndRotate(logs.ReasonRecovery, personal, remove...)
	if err != nil {
		return nil, err
	}
	d.recovery = nil
	return out, nil
}

// removedIn reports whether the log knows the authority and shows it removed.
func removedIn(l *logs.AccountLog, id logs.ID) bool {
	a, ok := l.Authority(id)
	if !ok {
		return false
	}
	return a.Removed
}

// ConfirmByHistory confirms the device after the user explicitly recognised the complete authority history of the
// log up to seen (CF-5, full loss without another device). seen must be the log's current head.
func (d *Device) ConfirmByHistory(seen logs.LogRef) error {
	if seen != d.log.Head() {
		return ErrConfirm
	}
	d.status = StatusConfirmed
	d.history = true
	return nil
}
