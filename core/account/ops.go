package account

import (
	"crypto/subtle"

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
	if o.Authority != (logs.ID{}) {
		authority = o.Authority
	}
	keys, identity := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	ak, tk := randomKey(), randomKey()
	rec := logs.AuthorityRecord{
		ID: authority, Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(keys.Bundle()),
		Name: encryptName(ak, account, authority, 0, o.Name), Storage: o.Storage,
	}
	d := newDevice(logs.NewAccountLog(account), keys, authority, ak, 0, StatusConfirmed, JoinedGenesis, o)
	d.identity = identity
	b := newBuilder(d.log, o.now())
	g := b.add(logs.TypeGenesis, logs.GenesisBody{
		Account: account, Identity: logs.KeyOf(identity.Bundle()), Authority: rec,
		AKCommit: logs.AKCommit(account, 0, ak), PersonalVault: vault, MinVersion: logs.BaseVersion,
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

// KeyringWrap returns the keyring wrap of a vault key the account administers (TK-2): Wrap(AK_e, "tk", {account,
// ak_epoch: e, vault, epoch}, TK) under the AK of the log's current epoch, as a Blob of kind BlobKeyring to store
// with the server. The TK must match tk_commit of the epoch in the caller's validated vault log v (TK-1). Only a
// writable device creates wraps (UC-2: logs.ErrUnconfirmed, FR-4: logs.ErrFork, ErrAKOutdated).
func (d *Device) KeyringWrap(v *logs.VaultLog, epoch uint64, tk crypto.Secret) (Blob, error) {
	if err := d.writable(); err != nil {
		return Blob{}, err
	}
	if err := v.CheckTK(epoch, tk); err != nil {
		return Blob{}, err
	}
	return keyringBlob(d.ak, d.log.Account(), d.akEpoch, v.Vault(), epoch, tk), nil
}

// OpenKeyring opens a keyring wrap of the personal (or an administered) vault and checks the TK against the vault
// log's tk_commit (TK-1, TK-2). The wrap may be under any AK epoch the device holds: the current AK and every older
// one loaded through the ak-prev chain (LoadAKChain, AK-4), newest first. If no held AK opens it, the error of the
// last attempt is returned (crypto.ErrAuth).
func (d *Device) OpenKeyring(v *logs.VaultLog, epoch uint64, wrap []byte) (crypto.Secret, error) {
	var last error = ErrAK
	for i := d.log.Epoch().Epoch + 1; i > 0; i-- {
		ak, ok := d.heldAK(i - 1)
		if !ok {
			continue
		}
		ad := keyringAD{d.log.Account(), i - 1, v.Vault(), epoch}
		tk, err := crypto.Unwrap(ak, "tk", mustCBOR(ad), wrap)
		if err != nil {
			last = err
			continue
		}
		if err := v.CheckTK(epoch, tk); err != nil {
			return nil, err
		}
		return tk, nil
	}
	return nil, last
}

// LoadIdentity opens the identity wrap of the current epoch (ID-K1) and checks that it yields the identity in the
// account log. It needs the current AK (ErrAKOutdated otherwise).
func (d *Device) LoadIdentity(wrap []byte) error {
	if !d.akCurrent() {
		return ErrAKOutdated
	}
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

// IdentityOf opens the identity wrap of an epoch with the AK of that epoch, which the device must hold (the current
// AK, or an older one loaded through the ak-prev chain, AK-4), and checks the seed against the identity of that
// epoch in the account log (ID-K1). Superseded identities open TK envelopes that vault admins sealed before the
// account rotated (VL-6). An unknown epoch or a wrap that does not yield the logged identity is ErrIdentity, an AK
// the device does not hold ErrAK.
func (d *Device) IdentityOf(epoch uint64, wrap []byte) (*crypto.AuthorityKeys, error) {
	ep, ok := d.log.EpochOf(epoch)
	if !ok {
		return nil, ErrIdentity
	}
	ak, ok := d.heldAK(epoch)
	if !ok {
		return nil, ErrAK
	}
	seed, err := crypto.Unwrap(ak, "identity", mustCBOR(identityAD{d.log.Account(), epoch, ep.Identity.Kid()}), wrap)
	if err != nil {
		return nil, wrapErr(ErrIdentity, err)
	}
	id, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		return nil, wrapErr(ErrIdentity, err)
	}
	if id.Kid() != ep.Identity.Kid() {
		return nil, ErrIdentity
	}
	return id, nil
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
	rec := boundRecord{AuthorityRecord: logs.AuthorityRecord{
		ID: authority, Kind: logs.AuthorityPasskey, Bundle: logs.KeyOf(pk.Bundle()),
		Name:         encryptName(d.ak, l.Account(), authority, l.Epoch().Epoch, name),
		CredentialID: credentialID, Synced: &synced,
	}, kb: BindKey(prf, authority)}
	return d.addAuthorities([]boundRecord{rec})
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
	codes, recs := d.newRecoverySet()
	out, err := d.addAuthorities(recs)
	if err != nil {
		return nil, nil, err
	}
	return codes, out, nil
}

// RecoverySet is a recovery-code set that nothing has signed yet (05 §7, RC-K1): fresh codes and authority ids.
// A client that shows the codes before it signs (the desktop app: the user types one back first, CD-1…CD-4) keeps
// a RecoverySet until the confirmation and signs it with ReplaceRecoveryCodesWith; until then it exists nowhere
// else. Wipe drops the codes.
type RecoverySet struct {
	set   logs.ID
	ids   []logs.ID
	codes []crypto.Secret
}

// NewRecoverySet generates a recovery-code set of RecoverySetSize fresh codes.
func NewRecoverySet() *RecoverySet {
	s := &RecoverySet{set: logs.NewID()}
	for range RecoverySetSize {
		s.ids = append(s.ids, logs.NewID())
		s.codes = append(s.codes, crypto.GenerateCode())
	}
	return s
}

// Codes returns the text forms of the codes for the sheet (RC-K2); none after Wipe.
func (s *RecoverySet) Codes() []string {
	out := make([]string, 0, len(s.codes))
	for _, c := range s.codes {
		out = append(out, must(crypto.FormatCode(c))) // GenerateCode makes formattable codes
	}
	return out
}

// Contains reports whether typed is the text form of one of the codes (CD-3: the user typed one back); the
// comparison is constant-time per code, and a text that does not parse is not contained.
func (s *RecoverySet) Contains(typed string) bool {
	got, _ := crypto.ParseCode(typed) // a text that does not parse is nil and equals no code
	defer got.Wipe()
	found := false
	for _, c := range s.codes {
		if subtle.ConstantTimeCompare(got, c) == 1 {
			found = true
		}
	}
	return found
}

// Wipe overwrites the codes; the set cannot be signed afterwards.
func (s *RecoverySet) Wipe() {
	for _, c := range s.codes {
		c.Wipe()
	}
	s.codes = nil
}

// ReplaceRecoveryCodes creates a new recovery-code set and retires the old codes (ReplaceRecoveryCodesWith with
// NewRecoverySet). It returns the code texts for the sheet (RC-K2) and the removed authorities (to revoke at the
// server, RV-5).
func (d *Device) ReplaceRecoveryCodes(personal *logs.VaultLog) ([]string, *Output, []logs.ID, error) {
	set := NewRecoverySet()
	out, removed, err := d.ReplaceRecoveryCodesWith(set, personal)
	if err != nil {
		return nil, nil, nil, err
	}
	return set.Codes(), out, removed, nil
}

// CheckRecoveryCodes reports whether ReplaceRecoveryCodesWith would sign a new set now: it runs the same checks
// and signs nothing. A client that shows the codes before it signs calls it first, so that it does not show codes
// that cannot be stored.
func (d *Device) CheckRecoveryCodes(personal *logs.VaultLog) error {
	_, err := d.replaceable(personal)
	return err
}

// replaceable checks that the device may replace its recovery codes and returns the active codes to remove.
func (d *Device) replaceable(personal *logs.VaultLog) ([]logs.ID, error) {
	if err := d.writableNoPending(); err != nil {
		return nil, err
	}
	if d.recovery != nil {
		return nil, ErrState
	}
	var old []logs.ID
	active := 0
	for _, a := range d.log.Authorities() {
		if a.Removed {
			continue
		}
		active++
		if a.Kind == logs.AuthorityRecovery {
			old = append(old, a.ID)
		}
	}
	if active+RecoverySetSize > logs.MaxActiveAuthorities {
		return nil, ErrAuthorityLimit
	}
	if len(old) == 0 {
		return nil, nil
	}
	return old, checkPersonal(d.log, personal, 0)
}

// ReplaceRecoveryCodesWith signs the recovery-code set s and retires the old codes (05 §7, RC-K1): 8×
// add-authority (a new set), then remove-authority for every active recovery authority of earlier sets (AL-4) and a
// rotation (reason "scheduled": the old codes were not used, but AL-4 requires it; AL-6 seals the new AK to the new
// codes as well). Without an active old code it only adds the set (as AddRecoveryCodes, no rotation). It returns
// the removed authorities (to revoke at the server, RV-5).
//
// Before it signs anything it refuses a wiped set (ErrState), a device with a recovery in progress (ErrState:
// CompleteRecovery first), a set that would exceed the active-authority limit while old and new codes are both
// active (ErrAuthorityLimit, AL-2) and, when it rotates, a personal vault log that is not ready (ErrPersonalVault,
// as Rotate).
func (d *Device) ReplaceRecoveryCodesWith(s *RecoverySet, personal *logs.VaultLog) (*Output, []logs.ID, error) {
	if len(s.codes) != RecoverySetSize {
		return nil, nil, ErrState
	}
	old, err := d.replaceable(personal)
	if err != nil {
		return nil, nil, err
	}
	recs := d.recoveryRecords(s)
	if len(old) == 0 {
		return must(d.addAuthorities(recs)), nil, nil // checked above: room for the set
	}
	b := newBuilder(d.log, d.opts.now())
	envs := d.addRecords(b, recs)
	for _, id := range old {
		b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: id}, d.keys)
	}
	out := must(d.rotate(b, logs.ReasonScheduled, personal)) // checked above: room for the set, old codes active
	out.Envelopes = append(envs, out.Envelopes...)
	return out, old, nil
}

// newRecoverySet derives a fresh set of RecoverySetSize recovery authorities and returns the code texts.
func (d *Device) newRecoverySet() ([]string, []boundRecord) {
	s := NewRecoverySet()
	return s.Codes(), d.recoveryRecords(s)
}

// recoveryRecords derives the recovery authorities of a set (RC-K1) with their binding keys and names under the
// current AK.
func (d *Device) recoveryRecords(s *RecoverySet) []boundRecord {
	l := d.log
	recs := make([]boundRecord, 0, RecoverySetSize)
	for i, code := range s.codes {
		id := s.ids[i]
		keys := must(crypto.DeriveAuthorityKeys(code, id[:]))
		idx := uint64(i)
		recs = append(recs, boundRecord{AuthorityRecord: logs.AuthorityRecord{
			ID: id, Kind: logs.AuthorityRecovery, Bundle: logs.KeyOf(keys.Bundle()),
			Name: encryptName(d.ak, l.Account(), id, l.Epoch().Epoch, "recovery code"), Set: &s.set, Index: &idx,
		}, kb: BindKey(code, id)})
	}
	return recs
}

// boundRecord is an authority record of a kind that carries a binding tag (passkey, recovery, emergency; AB-1)
// together with its K_bind. The tag names the position the record's entry extends (02 §3.4), so addRecords computes
// it when it places the entry on the validated head and wipes K_bind at once.
type boundRecord struct {
	logs.AuthorityRecord
	kb crypto.Secret
}

// addAuthorities appends add-authority entries signed by the device and seals an AK envelope to each new authority.
func (d *Device) addAuthorities(recs []boundRecord) (*Output, error) {
	b := newBuilder(d.log, d.opts.now())
	envs := d.addRecords(b, recs)
	if err := d.commit(b.out); err != nil {
		return nil, err
	}
	return &Output{Account: b.out, Envelopes: envs}, nil
}

// addRecords adds an add-authority entry signed by the device to the builder for each record, with the binding tag
// for the position the entry extends (AB-1, 02 §3.4), and returns the AK envelopes of the current AK to the new
// authorities (AL-3). K_bind of each record is wiped afterwards.
func (d *Device) addRecords(b *builder, recs []boundRecord) []Envelope {
	var envs []Envelope
	for _, br := range recs {
		r := br.AuthorityRecord
		bind := BindTag(br.kb, d.log.Account(), d.log.GenesisHash(), r.ID, r.Kind, b.at())
		br.kb.Wipe()
		r.Bind = &bind
		e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: r}, d.keys)
		envs = append(envs, sealAK(d.log.Account(), d.keys, r.Bundle.B, e.Hash(), nil, logs.AKPayload{AK: d.ak}))
	}
	return envs
}

// Rotate performs a rotation (05 §6 steps 3 and 4) without removals, for example a scheduled one or to complete a
// pending rotation (AL-5). personal is the validated personal vault log, synced so that its epoch is the account's
// personal epoch; otherwise Rotate fails with ErrPersonalVault before it signs anything.
func (d *Device) Rotate(reason string, personal *logs.VaultLog) (*Output, error) {
	return d.RemoveAndRotate(reason, personal)
}

// RemoveAndRotate removes authorities and rotates AK, identity and the personal TK in one operation (05 §6 steps
// 2–4, AL-4, AL-6): remove-authority entries, the rotate entry signed by this device and the new identity, AK
// envelopes for every remaining authority except this device, the ak-prev and identity wraps, the personal vault's
// rotate and the keyring wrap of the new personal TK. Re-anchoring other logs (step 5) is the caller's.
//
// The personal vault log is checked first (ErrPersonalVault): it must be the account's personal vault, non-empty
// and at the account's personal epoch (a lost personal rotate is completed with CompletePersonalRotation).
func (d *Device) RemoveAndRotate(reason string, personal *logs.VaultLog, remove ...logs.ID) (*Output, error) {
	if err := d.writable(); err != nil {
		return nil, err
	}
	if err := checkPersonal(d.log, personal, 0); err != nil {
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
	_, pe := d.log.PersonalVault()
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
		if d.distrust[a.Kid()] {
			continue // removed in a branch this device abandoned: never sealed an AK again
		}
		out.Envelopes = append(out.Envelopes, sealAK(account, d.keys, a.Bundle.B, e.Hash(), nil, logs.AKPayload{AK: ak1}))
	}
	ve, kb := personalRotate(personal, account, e.Ref(), cur+1, ak1, tk1, id1, d.opts.now())
	out.Vault = []*logs.Entry{ve}
	out.Blobs = append(out.Blobs, kb)
	d.prev[cur] = d.ak
	d.ak, d.akEpoch, d.identity = ak1, cur+1, id1
	out.Local = d.local()
	return out, nil
}

// personalRotate builds the personal vault's rotate to the next epoch, signed by the identity id at the account-log
// position ref (VL-2, VL-5), and the keyring wrap of its TK under ak of akEpoch (TK-2).
func personalRotate(personal *logs.VaultLog, account logs.ID, ref logs.LogRef, akEpoch uint64, ak, tk crypto.Secret,
	id *crypto.AuthorityKeys, now uint64) (*logs.Entry, Blob) {
	pv := personal.Vault()
	vEpoch := personal.Epoch() + 1
	// The rotate follows the last validated entry, not Head: after an account rotation every earlier entry waits
	// for exactly this rotate as its anchor (AN-1), so Head (the last usable position) lies before them.
	last, _ := personal.Entry(personal.Len() - 1) // checkPersonal: the log is not empty
	prev := last.Hash()
	ve := must(logs.NewEntry(logs.Draft{
		Log: logs.LogID{Kind: logs.KindVault, ID: pv}, Seq: last.Seq + 1, Prev: &prev, Time: now,
		Type: logs.TypeRotate, Body: logs.VaultRotateBody{Epoch: vEpoch, TKCommit: logs.TKCommit(pv, vEpoch, tk),
			Envelopes: []logs.EnvelopeRef{}},
		Signers: []logs.Signer{{Account: account, Ref: ref}},
	})).Sign(id)
	return ve, keyringBlob(ak, account, akEpoch, pv, vEpoch, tk)
}

// checkPersonal checks the personal vault log before a rotation: present, the account's personal vault, non-empty
// and lag epochs behind the account's personal epoch (0 before a rotation, 1 to complete a lost personal rotate).
func checkPersonal(l *logs.AccountLog, personal *logs.VaultLog, lag uint64) error {
	if personal == nil {
		return ErrPersonalVault
	}
	pv, pe := l.PersonalVault()
	if personal.Vault() != pv {
		return ErrPersonalVault
	}
	if personal.Len() == 0 {
		return ErrPersonalVault
	}
	if personal.Epoch()+lag != pe {
		return ErrPersonalVault
	}
	return nil
}

// CompletePersonalRotation appends the personal vault's rotate that an account rotation requires (AL-6) when it is
// missing, for example because its upload failed after the account-log rotate was acknowledged (05 §18): personal
// must be the synced personal vault log exactly one epoch behind the account's personal epoch. It needs the
// current AK and identity (ErrState without the identity). The new TK gets a fresh keyring wrap.
func (d *Device) CompletePersonalRotation(personal *logs.VaultLog) (*Output, error) {
	if err := d.writable(); err != nil {
		return nil, err
	}
	if err := checkPersonal(d.log, personal, 1); err != nil {
		return nil, err
	}
	if d.identity == nil {
		return nil, ErrState
	}
	ve, kb := personalRotate(personal, d.log.Account(), d.log.Head(), d.akEpoch, d.ak, randomKey(), d.identity,
		d.opts.now())
	return &Output{Vault: []*logs.Entry{ve}, Blobs: []Blob{kb}}, nil
}
