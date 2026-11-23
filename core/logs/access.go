package logs

// VaultAccess answers "who may write vault V at vault-log position P" for item revisions and vault heads (04 IT-3,
// IT-4, HD-3…HD-6). *VaultLog implements it; core/items depends only on this interface. The interface is stable.
type VaultAccess interface {
	// Vault returns the vault id of the log.
	Vault() ID
	// Head returns the last validated (and anchored) position of the vault log.
	Head() LogRef
	// CanWrite returns nil if principal (an account id) held role write or admin in the vault-log state after
	// position at. It returns ErrFork if at.Hash differs from the validated entry at at.Seq, ErrRollback if at is
	// beyond the validated log, ErrAnchorPending if at lies after an unanchored object (AN-1), and ErrUnauthorised
	// if the principal had no write role there.
	CanWrite(principal ID, at LogRef) error
	// EpochAt returns the TK epoch in force after position at (same position errors as CanWrite).
	EpochAt(at LogRef) (uint64, error)
	// TKCommit returns tk_commit of the given epoch, and false if the epoch does not exist.
	TKCommit(epoch uint64) (Hash, bool)
}

var _ VaultAccess = (*VaultLog)(nil)

// Access answers the questions of core/items (items.WriteAuthority) from validated logs: the TK epoch of a vault at
// a vault-log position and the identity of an author who may write there. Identifiers have the same underlying
// types as in core/items, so an adapter only converts them.
type Access struct {
	res    Resolver
	vaults map[ID]*VaultLog
}

// NewAccess returns an Access that resolves authors through res.
func NewAccess(res Resolver) *Access { return &Access{res: res, vaults: map[ID]*VaultLog{}} }

// AddVault registers the validated copy of a vault log.
func (a *Access) AddVault(v *VaultLog) { a.vaults[v.Vault()] = v }

// vault returns a registered vault log.
func (a *Access) vault(id ID) (*VaultLog, error) {
	v, ok := a.vaults[id]
	if !ok {
		return nil, fail("IT-3", 0, ErrUnauthorised)
	}
	return v, nil
}

// VaultEpoch returns the TK epoch in the state of vault's log at p (IT-6, HD-4).
func (a *Access) VaultEpoch(vault ID, p LogRef) (uint64, error) {
	v, err := a.vault(vault)
	if err != nil {
		return 0, err
	}
	return v.EpochAt(p)
}

// Writer checks that author.Account holds write or admin in the state of vault's log at p (IT-3, HD-3) and returns
// the author's identity at author.Ref (SR-2). Superseded reports whether a later rotate exists in the author's
// account log; the caller applies AN-1 along its head chain. The author's account log must have the genesis kid of
// its grant (SR-5).
func (a *Access) Writer(vault ID, p LogRef, author Signer) (IdentityInfo, error) {
	v, err := a.vault(vault)
	if err != nil {
		return IdentityInfo{}, err
	}
	if err := v.CanWrite(author.Account, p); err != nil {
		return IdentityInfo{}, err
	}
	acct, err := a.res.Account(author.Account)
	if err != nil {
		return IdentityInfo{}, err
	}
	if err := v.bound(p.Seq, author.Account, acct); err != nil {
		return IdentityInfo{}, err
	}
	return acct.IdentityAt(author.Ref)
}
