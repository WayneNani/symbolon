package account

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// RecoverySetSize is the number of codes in a recovery-code set (RC-K1).
const RecoverySetSize = 8

// Create creates an account on its first device (05 §1 steps 1, 2 and 5): device authority, AK_0, identity of
// epoch 0, the account-log genesis, the personal vault's genesis, the identity wrap and the keyring wrap of TK_0.
// Passkeys and recovery codes are added afterwards (AddPasskey, AddCredential, AddRecoveryCodes).
func Create(o Options) (*Device, *Output, error) {
	if err := o.check(); err != nil {
		return nil, nil, err
	}
	account, authority, vault := logs.NewID(), logs.NewID(), logs.NewID()
	keys, identity := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	ak, tk := randomKey(), randomKey()
	rec := logs.AuthorityRecord{
		ID: authority, Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(keys.Bundle()),
		Name: encryptName(ak, account, authority, 0, o.Name), Storage: o.Storage,
	}
	d := &Device{
		log: logs.NewAccountLog(account), keys: keys, authority: authority, ak: ak, identity: identity,
		status: StatusConfirmed, joined: JoinedGenesis, opts: o, used: map[logs.ID]bool{},
	}
	b := newBuilder(d.log, o.now())
	g := b.add(logs.TypeGenesis, logs.GenesisBody{
		Account: account, Identity: logs.KeyOf(identity.Bundle()), Authority: rec,
		AKCommit: logs.AKCommit(account, 0, ak), PersonalVault: vault, MinVersion: logs.Version,
	}, identity, keys)
	must(0, d.commit(b.out)) // the genesis is built from checked options
	ve := must(logs.NewEntry(logs.Draft{
		Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Time: o.now(), Type: logs.TypeGenesis,
		Body: logs.VaultGenesisBody{
			Vault: vault, Owner: logs.Owner{Account: &logs.AccountRef{Account: account, Genesis: identity.Kid()}},
			Kind: logs.VaultPersonal, TKCommit: logs.TKCommit(vault, 0, tk),
		},
		Signers: []logs.Signer{{Account: account, Ref: g.Ref()}},
	})).Sign(identity)
	out := &Output{
		Account: b.out, Vault: []*logs.Entry{ve},
		Blobs: []Blob{d.identityBlob(ak, 0, identity), keyringBlob(ak, account, 0, vault, 0, tk)},
		Local: d.local(),
	}
	return d, out, nil
}

// identityBlob returns Wrap(AK_e, "identity", {account, epoch, identity}, seed) (ID-K1).
func (d *Device) identityBlob(ak crypto.Secret, epoch uint64, id *crypto.AuthorityKeys) Blob {
	w := wrapKey(ak, "identity", identityAD{d.log.Account(), epoch, id.Kid()}, id.Seed())
	return Blob{Kind: BlobIdentity, Ref: logs.HashOf(w), Bytes: w, Epoch: epoch}
}

// keyringBlob returns Wrap(AK_e, "tk", {account, ak_epoch, vault, epoch}, TK) (TK-2).
func keyringBlob(ak crypto.Secret, account logs.ID, akEpoch uint64, vault logs.ID, epoch uint64,
	tk crypto.Secret) Blob {
	w := wrapKey(ak, "tk", keyringAD{account, akEpoch, vault, epoch}, tk)
	return Blob{Kind: BlobKeyring, Ref: logs.HashOf(w), Bytes: w, Vault: vault, Epoch: epoch}
}

// OpenKeyring opens a keyring wrap of the personal (or an administered) vault under the current AK and checks the
// TK against the vault log's tk_commit (TK-1, TK-2).
func (d *Device) OpenKeyring(v *logs.VaultLog, epoch uint64, wrap []byte) (crypto.Secret, error) {
	ad := keyringAD{d.log.Account(), d.log.Epoch().Epoch, v.Vault(), epoch}
	tk, err := crypto.Unwrap(d.ak, "tk", mustCBOR(ad), wrap)
	if err != nil {
		return nil, err
	}
	if err := v.CheckTK(epoch, tk); err != nil {
		return nil, err
	}
	return tk, nil
}

// LoadIdentity opens the identity wrap of the current epoch (ID-K1) and checks that it yields the identity in the
// account log.
func (d *Device) LoadIdentity(wrap []byte) error {
	ep := d.log.Epoch()
	seed, err := crypto.Unwrap(d.ak, "identity", mustCBOR(identityAD{d.log.Account(), ep.Epoch, ep.Identity.Kid()}),
		wrap)
	if err != nil {
		return wrapErr(ErrIdentity, err)
	}
	id, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		return wrapErr(ErrIdentity, err)
	}
	if id.Kid() != ep.Identity.Kid() {
		return ErrIdentity
	}
	d.identity = id
	return nil
}

// AddPasskey adds a PRF passkey authority (05 §1 step 3, §7): the authority id must be the one whose PRFInput was
// evaluated; prf is the 32-byte PRF output. The entry carries the binding tag (AB-1) and the device seals the AK
// envelope to the passkey (AL-3).
func (d *Device) AddPasskey(prf crypto.Secret, authority logs.ID, credentialID []byte, synced bool,
	name string) (*Output, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, err
	}
	pk, err := crypto.DeriveAuthorityKeys(prf, authority[:])
	if err != nil {
		return nil, err
	}
	l := d.log
	bind := BindTag(prf, l.Account(), l.GenesisHash(), authority, logs.AuthorityPasskey)
	rec := logs.AuthorityRecord{
		ID: authority, Kind: logs.AuthorityPasskey, Bundle: logs.KeyOf(pk.Bundle()),
		Name: encryptName(d.ak, l.Account(), authority, l.Epoch().Epoch, name), Bind: &bind,
		CredentialID: credentialID, Synced: &synced,
	}
	return d.addAuthorities([]logs.AuthorityRecord{rec})
}

// AddCredential records a login-only passkey without PRF (02 §3.5, AL-8).
func (d *Device) AddCredential(credentialID []byte, name string) (*Output, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, err
	}
	l := d.log
	ct := must(crypto.CAEADSeal(d.ak, "credential-name", mustCBOR(credentialAD{l.Account(),
		logs.HashOf(credentialID), l.Epoch().Epoch}), []byte(name)))
	b := newBuilder(l, d.opts.now())
	b.add(logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: credentialID, Name: ct}, d.keys)
	if err := d.commit(b.out); err != nil {
		return nil, err
	}
	return &Output{Account: b.out}, nil
}

type credentialAD struct {
	Account    logs.ID   `cbor:"account"`
	Credential logs.Hash `cbor:"credential"`
	Epoch      uint64    `cbor:"epoch"`
}

// AddRecoveryCodes adds a recovery-code set (05 §1 step 4, RC-K1): 8 authorities derived from fresh codes, each with
// a binding tag and an AK envelope. It returns the code texts for the printed sheet (RC-K2).
func (d *Device) AddRecoveryCodes() ([]string, *Output, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, nil, err
	}
	l := d.log
	set := logs.NewID()
	codes := make([]string, 0, RecoverySetSize)
	recs := make([]logs.AuthorityRecord, 0, RecoverySetSize)
	for i := range uint64(RecoverySetSize) {
		code, id := crypto.GenerateCode(), logs.NewID()
		keys := must(crypto.DeriveAuthorityKeys(code, id[:]))
		bind := BindTag(code, l.Account(), l.GenesisHash(), id, logs.AuthorityRecovery)
		idx := i
		recs = append(recs, logs.AuthorityRecord{
			ID: id, Kind: logs.AuthorityRecovery, Bundle: logs.KeyOf(keys.Bundle()),
			Name: encryptName(d.ak, l.Account(), id, l.Epoch().Epoch, "recovery code"), Bind: &bind, Set: &set, Index: &idx,
		})
		codes = append(codes, must(crypto.FormatCode(code)))
	}
	out, err := d.addAuthorities(recs)
	if err != nil {
		return nil, nil, err
	}
	return codes, out, nil
}

// addAuthorities appends add-authority entries signed by the device and seals an AK envelope to each new authority.
func (d *Device) addAuthorities(recs []logs.AuthorityRecord) (*Output, error) {
	b := newBuilder(d.log, d.opts.now())
	out := &Output{}
	for _, r := range recs {
		e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: r}, d.keys)
		out.Envelopes = append(out.Envelopes, sealAK(d.log.Account(), d.keys, r.Bundle.B, e.Hash(), nil,
			logs.AKPayload{AK: d.ak}))
	}
	if err := d.commit(b.out); err != nil {
		return nil, err
	}
	out.Account = b.out
	return out, nil
}

// Rotate performs a rotation (05 §6 steps 3 and 4) without removals, for example a scheduled one or to complete a
// pending rotation (AL-5). personal is the validated personal vault log.
func (d *Device) Rotate(reason string, personal *logs.VaultLog) (*Output, error) {
	return d.RemoveAndRotate(reason, personal)
}

// RemoveAndRotate removes authorities and rotates AK, identity and the personal TK in one operation (05 §6 steps
// 2–4, AL-4, AL-6): remove-authority entries, the rotate entry signed by this device and the new identity, AK
// envelopes for every remaining authority except this device, the ak-prev and identity wraps, the personal vault's
// rotate and the keyring wrap of the new personal TK. Re-anchoring other logs (step 5) is the caller's.
func (d *Device) RemoveAndRotate(reason string, personal *logs.VaultLog, remove ...logs.ID) (*Output, error) {
	if err := d.writable(); err != nil {
		return nil, err
	}
	b := newBuilder(d.log, d.opts.now())
	for _, id := range remove {
		b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: id}, d.keys)
	}
	return d.rotate(b, reason, personal)
}

// rotate appends the rotate entry (signed by device and the new identity) to the builder's entries, commits them
// and produces envelopes, wraps and the personal vault rotate.
func (d *Device) rotate(b *builder, reason string, personal *logs.VaultLog) (*Output, error) {
	if personal == nil {
		return nil, ErrState
	}
	pv, pe := d.log.PersonalVault()
	if personal.Vault() != pv {
		return nil, ErrState
	}
	l := d.log
	account, cur := l.Account(), l.Epoch().Epoch
	ak1, tk1, id1 := randomKey(), randomKey(), crypto.GenerateAuthorityKeys()
	prev := wrapKey(ak1, "ak-prev", akPrevAD{account, cur}, d.ak)
	idBlob := d.identityBlob(ak1, cur+1, id1)
	e := b.add(logs.TypeRotate, logs.RotateBody{
		Epoch: cur + 1, AKCommit: logs.AKCommit(account, cur+1, ak1), AKPrev: logs.HashOf(prev),
		Identity: logs.KeyOf(id1.Bundle()), IdentityWrap: idBlob.Ref, PersonalEpoch: pe + 1, Reason: reason,
	}, d.keys, id1)
	if err := d.commit(b.out); err != nil {
		return nil, err
	}
	out := &Output{Account: b.out, Blobs: []Blob{{Kind: BlobAKPrev, Ref: logs.HashOf(prev), Bytes: prev, Epoch: cur},
		idBlob}}
	for _, a := range d.log.Authorities() {
		if a.Removed {
			continue
		}
		if a.ID == d.authority {
			continue
		}
		out.Envelopes = append(out.Envelopes, sealAK(account, d.keys, a.Bundle.B, e.Hash(), nil, logs.AKPayload{AK: ak1}))
	}
	vEpoch := personal.Epoch() + 1
	head := personal.Head()
	out.Vault = []*logs.Entry{must(logs.NewEntry(logs.Draft{
		Log: logs.LogID{Kind: logs.KindVault, ID: pv}, Seq: head.Seq + 1, Prev: &head.Hash, Time: d.opts.now(),
		Type: logs.TypeRotate, Body: logs.VaultRotateBody{Epoch: vEpoch, TKCommit: logs.TKCommit(pv, vEpoch, tk1),
			Envelopes: []logs.EnvelopeRef{}},
		Signers: []logs.Signer{{Account: account, Ref: e.Ref()}},
	})).Sign(id1)}
	out.Blobs = append(out.Blobs, keyringBlob(ak1, account, cur+1, pv, vEpoch, tk1))
	d.ak, d.identity = ak1, id1
	out.Local = d.local()
	return out, nil
}
