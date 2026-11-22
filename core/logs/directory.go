package logs

import "github.com/WayneNani/symbolon/core/crypto"

// Directory is the standard Resolver: the client's validated copies of other accounts' and orgs' logs, guarded by
// pins (PN-1…PN-4). A log whose genesis differs from the pin is refused with crypto.ErrKeyChanged (PN-3); the
// caller shows a key-change warning and stops sharing.
type Directory struct {
	accounts   map[ID]*AccountLog
	orgs       map[ID]*OrgLog
	pinnedAcc  map[ID]crypto.Kid
	pinnedOrgs map[ID]Hash
}

// NewDirectory returns an empty directory.
func NewDirectory() *Directory {
	return &Directory{
		accounts:   map[ID]*AccountLog{},
		orgs:       map[ID]*OrgLog{},
		pinnedAcc:  map[ID]crypto.Kid{},
		pinnedOrgs: map[ID]Hash{},
	}
}

// PinAccount pins an account by its AccountRef (PN-1). A different genesis kid for an already pinned account, or
// for a stored log, is crypto.ErrKeyChanged.
func (d *Directory) PinAccount(ref AccountRef) error {
	if old, ok := d.pinnedAcc[ref.Account]; ok {
		if err := crypto.CheckPin(old, ref.Genesis); err != nil {
			return err
		}
	}
	if l, ok := d.accounts[ref.Account]; ok {
		if err := crypto.CheckPin(ref.Genesis, l.GenesisKid()); err != nil {
			return err
		}
	}
	d.pinnedAcc[ref.Account] = ref.Genesis
	return nil
}

// Pinned reports whether an account is pinned.
func (d *Directory) Pinned(account ID) bool {
	_, ok := d.pinnedAcc[account]
	return ok
}

// AddAccount stores (or replaces) the validated copy of an account log. A log whose genesis kid differs from the
// pin is refused (crypto.ErrKeyChanged).
func (d *Directory) AddAccount(l *AccountLog) error {
	if pin, ok := d.pinnedAcc[l.Account()]; ok {
		if err := crypto.CheckPin(pin, l.GenesisKid()); err != nil {
			return err
		}
	}
	d.accounts[l.Account()] = l
	return nil
}

// Account implements Resolver. An unknown account is ErrUnauthorised (its signatures cannot be checked).
func (d *Directory) Account(id ID) (*AccountLog, error) {
	l, ok := d.accounts[id]
	if !ok {
		return nil, fail("SR-2", 0, ErrUnauthorised)
	}
	return l, nil
}

// PinOrg pins an org by its OrgRef (PN-4).
func (d *Directory) PinOrg(ref OrgRef) error {
	if old, ok := d.pinnedOrgs[ref.Org]; ok {
		if old != ref.Genesis {
			return crypto.ErrKeyChanged
		}
	}
	d.pinnedOrgs[ref.Org] = ref.Genesis
	return nil
}

// AddOrg stores the validated copy of an org log; a genesis different from the pin is crypto.ErrKeyChanged.
func (d *Directory) AddOrg(o *OrgLog) error {
	ref := o.Ref()
	if pin, ok := d.pinnedOrgs[ref.Org]; ok {
		if pin != ref.Genesis {
			return crypto.ErrKeyChanged
		}
	}
	d.orgs[ref.Org] = o
	return nil
}

// Org implements Resolver: the stored org log must have the genesis named by ref (crypto.ErrKeyChanged otherwise).
func (d *Directory) Org(ref OrgRef) (*OrgLog, error) {
	o, ok := d.orgs[ref.Org]
	if !ok {
		return nil, fail("VL-7", 0, ErrUnauthorised)
	}
	if o.Ref().Genesis != ref.Genesis {
		return nil, crypto.ErrKeyChanged
	}
	return o, nil
}
