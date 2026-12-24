package logs

import (
	"bytes"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Vault-log entry types (03 §5). "genesis" and "rotate" are shared with the account log.
const (
	TypeGrant   = "grant"
	TypeSetRole = "set-role"
	TypeRevoke  = "revoke"
	TypeAnchor  = "anchor"
	// TypeBreakGlass and TypeEndBreakGlass set up and end a break-glass setup (15 §3, BG-1, BG-2).
	TypeBreakGlass    = "breakglass"
	TypeEndBreakGlass = "end-breakglass"
)

// Role is a vault role (03 §5).
type Role string

// Vault roles. RoleNone marks a principal that is not active.
const (
	RoleNone  Role = ""
	RoleRead  Role = "read"
	RoleWrite Role = "write"
	RoleAdmin Role = "admin"
)

// VaultKind is the kind of a vault.
type VaultKind string

// Vault kinds.
const (
	VaultPersonal VaultKind = "personal"
	VaultShared   VaultKind = "shared"
	VaultSecrets  VaultKind = "secrets"
)

// Owner is the owner of a vault: exactly one of Account and Org is set.
type Owner struct {
	Account *AccountRef `cbor:"account,omitempty"`
	Org     *OrgRef     `cbor:"org,omitempty"`
}

// Principal is a vault principal: exactly one of Account and Machine is set.
type Principal struct {
	Account *AccountRef `cbor:"account,omitempty"`
	Machine *ID         `cbor:"machine,omitempty"`
}

// ID returns the principal id (account id or machine id) and false if the principal is not exactly one of both.
func (p Principal) ID() (ID, bool) {
	if p.Account == nil {
		return machineID(p.Machine)
	}
	if p.Machine != nil {
		return ID{}, false
	}
	return p.Account.Account, true
}

func machineID(m *ID) (ID, bool) {
	if m == nil {
		return ID{}, false
	}
	return *m, true
}

// VaultGenesisBody is the body of a vault-log genesis.
type VaultGenesisBody struct {
	Vault    ID        `cbor:"vault"`
	Owner    Owner     `cbor:"owner"`
	Kind     VaultKind `cbor:"kind"`
	TKCommit Hash      `cbor:"tk_commit"`
}

// GrantBody is the body of grant.
type GrantBody struct {
	Principal Principal `cbor:"principal"`
	Bundle    Key       `cbor:"bundle"`
	Role      Role      `cbor:"role"`
	Epoch     uint64    `cbor:"epoch"`
	Envelope  Hash      `cbor:"envelope"`
	Via       []ID      `cbor:"via,omitempty"`
	// Until is the Unix time from which the grant is expired (15 TG-1); 0 (absent) for a permanent grant.
	Until uint64 `cbor:"until,omitempty"`
	// Request is the request_hash of the access request the grant answers (15 AR-4, AR-7), or nil.
	Request *Hash `cbor:"request,omitempty"`
}

// VaultSetRoleBody is the body of a vault-log set-role. Head is present only with role read (VL-11).
type VaultSetRoleBody struct {
	Principal ID          `cbor:"principal"`
	Role      Role        `cbor:"role"`
	Head      HeadBinding `cbor:"head,omitzero"`
}

// RevokeBody is the body of revoke.
type RevokeBody struct {
	Principal ID          `cbor:"principal"`
	Head      HeadBinding `cbor:"head,omitzero"`
}

// EnvelopeRef references the TK envelope of a principal in a vault rotate.
type EnvelopeRef struct {
	Principal ID   `cbor:"principal"`
	Envelope  Hash `cbor:"envelope"`
}

// VaultRotateBody is the body of a vault-log rotate. Envelopes must not be nil (an empty list is encoded as []).
type VaultRotateBody struct {
	Epoch     uint64        `cbor:"epoch"`
	TKCommit  Hash          `cbor:"tk_commit"`
	Envelopes []EnvelopeRef `cbor:"envelopes"`
	Head      HeadBinding   `cbor:"head,omitzero"`
}

// AnchorBody is the body of an org-log anchor (03 §7): empty, or the accounts whose AN-1 obligations the anchor
// releases (AN-4).
type AnchorBody struct {
	Release []ID `cbor:"release,omitempty"`
}

// VaultAnchorBody is the body of a vault-log anchor (AnchorBody). Head is present only with a release (VL-11).
type VaultAnchorBody struct {
	Release []ID        `cbor:"release,omitempty"`
	Head    HeadBinding `cbor:"head,omitzero"`
}

// VaultResolveForkBody is the body of a vault-log resolve-fork (VL-10); account and org logs have ResolveForkBody.
type VaultResolveForkBody struct {
	Abandoned LogRef      `cbor:"abandoned"`
	Head      HeadBinding `cbor:"head,omitzero"`
}

// TKContext is the ctx of a TK envelope (02 §10, op "tk").
type TKContext struct {
	Op        string `cbor:"op"`
	Vault     ID     `cbor:"vault"`
	Epoch     uint64 `cbor:"epoch"`
	Principal ID     `cbor:"principal"`
}

// TKContextBytes returns CBOR(ctx) of a TK envelope.
func TKContextBytes(vault ID, epoch uint64, principal ID) []byte {
	return mustMarshal(TKContext{Op: "tk", Vault: vault, Epoch: epoch, Principal: principal})
}

// TKPayload is the payload of a TK envelope (TK-3): TKs of the epochs first, first+1, ….
type TKPayload struct {
	First uint64   `cbor:"first"`
	TKs   [][]byte `cbor:"tks"`
}

// VaultPrincipal is a principal of a vault with its role history.
type VaultPrincipal struct {
	ID        ID
	Principal Principal
	Bundle    *crypto.Bundle // bundle of the latest grant
	Until     uint64         // until of the latest grant (15 TG-1), 0 for a permanent grant
	roles     history[Role]
	untils    history[uint64] // until of each grant by seq (03 FR-8 compares it)
}

// RoleAt returns the principal's role in the state after entry s.
func (p *VaultPrincipal) RoleAt(s uint64) Role {
	r, _ := p.roles.at(s)
	return r
}

// VaultLog is a client's validated copy of a vault log (03 §5).
type VaultLog struct {
	chain
	signers    signerSet
	anchors    anchors
	genesis    VaultGenesisBody
	tkCommits  []Hash
	epochs     history[uint64]
	pendingRot history[bool]
	principals map[ID]*VaultPrincipal
	senders    []*crypto.Bundle // identity bundle of each entry's signer
	orgRef     LogRef
	requests   map[Hash]uint64 // request_hash → seq of the grant that names it (15 AR-7)
	setups     []*BreakGlass   // every break-glass setup of the log, in log order (15 §3)
	barriers   []Barrier       // every entry with head, in log order (VL-11)
}

// NewVaultLog returns an empty copy of the vault log of vault, resolving signers and owners through res.
func NewVaultLog(vault ID, res Resolver) *VaultLog {
	return &VaultLog{
		chain:      newChain(LogID{Kind: KindVault, ID: vault}),
		signers:    newSignerSet(res),
		principals: map[ID]*VaultPrincipal{},
		requests:   map[Hash]uint64{},
	}
}

// ReplayVault validates entries from genesis. On failure it returns the copy with the valid prefix and the error;
// if an object waits for an anchor it returns the copy and ErrAnchorPending (AN-1). An entry whose org log waits for
// an anchor (VL-7) also stops the replay with ErrAnchorPending, then the copy holds only the prefix before it: only
// a copy of every entry is the vault log's own pending state.
func ReplayVault(vault ID, res Resolver, entries []*Entry) (*VaultLog, error) {
	v := NewVaultLog(vault, res)
	if err := v.appendAll(entries); err != nil {
		return v, err
	}
	return v, v.Pending()
}

// Sync validates served entries against the copy and appends what extends it (FR-2, FR-6: a fork stops the log).
func (v *VaultLog) Sync(served []*Entry) error {
	fresh, fork, err := v.compare(served)
	if err != nil {
		return err
	}
	if fork != noFork {
		return fail("FR-6", uint64(fork), ErrFork) //nolint:gosec // G115: fork ≥ 0 here
	}
	if err := v.appendAll(fresh); err != nil {
		return err
	}
	return v.Pending()
}

func (v *VaultLog) appendAll(entries []*Entry) error {
	for _, e := range entries {
		if err := v.Append(e); err != nil {
			return err
		}
	}
	return nil
}

// Vault returns the vault id.
func (v *VaultLog) Vault() ID { return v.id.ID }

// Owner returns the vault owner.
func (v *VaultLog) Owner() Owner { return v.genesis.Owner }

// Kind returns the vault kind.
func (v *VaultLog) Kind() VaultKind { return v.genesis.Kind }

// Pending returns ErrAnchorPending if an object signed with a superseded identity is not anchored yet (AN-1).
func (v *VaultLog) Pending() error { return pendingErr(&v.anchors) }

// Head returns the last position whose state may be used (before the earliest unanchored object).
func (v *VaultLog) Head() LogRef { return usableHead(&v.chain, &v.anchors) }

// Epoch returns the current TK epoch (at Head).
func (v *VaultLog) Epoch() uint64 {
	e, _ := v.epochs.at(v.Head().Seq)
	return e
}

// RotationPending reports whether a revoke awaits its rotate (VL-4, VL-8) at Head.
func (v *VaultLog) RotationPending() bool {
	p, _ := v.pendingRot.at(v.Head().Seq)
	return p
}

// ClosingPosition returns the seq of the last usable entry after which a head of the vault should follow (04 HD-10): an
// entry that ends an account's right to write (revoke, set-role to read, resolve-fork), starts a new epoch (rotate) or
// makes waiting heads of an account usable (an anchor with a release). Once the head chain holds a head at this
// position or later, HD-4 keeps out every head that references an earlier one. 0: no such entry, or a barrier follows
// the last one: it fixes the whole chain before it (HD-11), and every such entry after it is a barrier too (VL-12).
func (v *VaultLog) ClosingPosition() uint64 {
	if len(v.Barriers()) > 0 {
		return 0
	}
	for seq := v.Head().Seq; seq > 0; seq-- {
		if closes(v.entries[seq]) {
			return seq
		}
	}
	return 0
}

// closes reports whether an entry with a checked body ends a right to write, starts an epoch or releases waiting heads:
// in version 3 it carries head (VL-11), before it asks for a head after it (ClosingPosition).
func closes(e *Entry) bool {
	switch e.Type {
	case TypeRevoke, TypeRotate, TypeResolveFork:
		return true
	case TypeSetRole:
		b := CheckedBody[VaultSetRoleBody](e.Body)
		return b.Role == RoleRead
	case TypeAnchor:
		b := CheckedBody[VaultAnchorBody](e.Body)
		return len(b.Release) > 0
	default:
		return false
	}
}

// RevokedSinceRotate returns the revoke entries after the last rotate whose principal is not active after the last
// entry of the copy, by position: the removals that a pending rotation completes (VL-4, 05 RV-7).
func (v *VaultLog) RevokedSinceRotate() []*Entry {
	var out []*Entry
	for i := len(v.entries); i > 0; i-- {
		e := v.entries[i-1]
		if e.Type == TypeRotate {
			break
		}
		if e.Type != TypeRevoke {
			continue
		}
		if v.principals[RevokedPrincipal(e)].RoleAt(v.Len()-1) == RoleNone {
			out = append(out, e)
		}
	}
	slices.Reverse(out)
	return out
}

// RevokedPrincipal returns the principal of a validated revoke entry.
func RevokedPrincipal(e *Entry) ID {
	b := CheckedBody[RevokeBody](e.Body)
	return b.Principal
}

// TKCommit returns tk_commit of an epoch.
func (v *VaultLog) TKCommit(epoch uint64) (Hash, bool) {
	if epoch >= uint64(len(v.tkCommits)) {
		return Hash{}, false
	}
	return v.tkCommits[epoch], true
}

// Principals returns the principals active at Head, sorted by id.
func (v *VaultLog) Principals() []*VaultPrincipal { return v.activeAt(v.Head().Seq) }

// Active returns the principals active after the last entry of the copy, also while that entry waits for an anchor
// (AN-1): the principals a rotate must address (VL-5).
func (v *VaultLog) Active() []*VaultPrincipal { return v.activeAt(v.Len() - 1) }

// LastEpoch returns the TK epoch after the last entry of the copy, also while that entry waits for an anchor.
func (v *VaultLog) LastEpoch() uint64 {
	e, _ := v.epochs.at(v.Len() - 1)
	return e
}

// EnvelopeFor returns the hash of the TK envelope that the entry at seq addresses to principal (the envelope of a
// grant of that principal, or its element of a rotate), and false if the entry addresses none to it.
func (v *VaultLog) EnvelopeFor(seq uint64, principal ID) (Hash, bool) {
	if seq >= v.Len() {
		return Hash{}, false
	}
	h, _, _, ok := v.envelopeRef(seq, principal)
	return h, ok
}

// Accounts returns the ids of every account that is or was a principal of the vault (the creator included), sorted.
// A verifier of the vault log needs each of their account logs (VL-3, SR-2), so a machine, which reads only its
// owner's account log, can use a vault only if this is the owner alone (05 MA-6).
func (v *VaultLog) Accounts() []ID {
	var out []ID
	for id, p := range v.principals {
		if p.Principal.Account != nil {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, compareID)
	return out
}

// Principal returns a principal (active or not).
func (v *VaultLog) Principal(id ID) (*VaultPrincipal, bool) {
	p, ok := v.principals[id]
	return p, ok
}

// activeAt returns the principals active after entry s, sorted by id.
func (v *VaultLog) activeAt(s uint64) []*VaultPrincipal {
	var out []*VaultPrincipal
	for _, p := range v.principals {
		if p.RoleAt(s) != RoleNone {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *VaultPrincipal) int { return compareID(a.ID, b.ID) })
	return out
}

// RoleAt returns the role of a principal in the state after position at (VaultAccess position errors).
func (v *VaultLog) RoleAt(principal ID, at LogRef) (Role, error) {
	if err := usable(&v.chain, &v.anchors, at); err != nil {
		return RoleNone, err
	}
	return v.roleAt(principal, at.Seq), nil
}

func (v *VaultLog) roleAt(principal ID, s uint64) Role {
	p, ok := v.principals[principal]
	if !ok {
		return RoleNone
	}
	return p.RoleAt(s)
}

// CanWrite implements VaultAccess.
func (v *VaultLog) CanWrite(principal ID, at LogRef) error {
	r, err := v.RoleAt(principal, at)
	if err != nil {
		return err
	}
	switch r {
	case RoleWrite, RoleAdmin:
		return nil
	default:
		return fail("IT-3", at.Seq, ErrUnauthorised)
	}
}

// EpochAt implements VaultAccess.
func (v *VaultLog) EpochAt(at LogRef) (uint64, error) {
	if err := usable(&v.chain, &v.anchors, at); err != nil {
		return 0, err
	}
	e, _ := v.epochs.at(at.Seq)
	return e, nil
}

// Append validates the next entry (LV-1…LV-9, SR-2…SR-4, VL-1…VL-7) and applies it. On error the copy is unchanged.
// An entry signed with a superseded identity is applied tentatively; its state is not used until it is anchored
// (AN-1).
func (v *VaultLog) Append(e *Entry) error {
	if err := v.admit(e); err != nil {
		return err
	}
	if e.Proposal != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if len(e.Sigs) != 1 {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	rs, err := v.signers.resolve(e)
	if err != nil {
		return err
	}
	if err := verifyAll(e, rs); err != nil {
		return err
	}
	signer := rs[0]
	if e.Seq == 0 {
		err = v.applyGenesis(e, signer)
	} else {
		err = v.applyNext(e, signer)
	}
	if err != nil {
		return err
	}
	if e.OrgRef != nil {
		v.orgRef = *e.OrgRef
	}
	v.signers.commit(rs)
	v.anchors.observe(e.Seq, rs)
	v.senders = append(v.senders, signer.info.Bundle)
	v.push(e, e.Hash())
	return nil
}

// applyGenesis validates and applies the vault genesis (VL-1).
func (v *VaultLog) applyGenesis(e *Entry, s resolved) error {
	if e.Type != TypeGenesis {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	var b VaultGenesisBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if b.Vault != v.id.ID {
		return fail("VL-1", e.Seq, ErrMalformed)
	}
	if !validVaultKind(b.Kind) {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if err := v.checkOwner(e, &b, s); err != nil {
		return err
	}
	ref := AccountRef{Account: s.Account, Genesis: s.acct.GenesisKid()}
	v.genesis = b
	v.tkCommits = []Hash{b.TKCommit}
	v.epochs.set(0, 0)
	v.pendingRot.set(0, false)
	v.principals[s.Account] = &VaultPrincipal{ID: s.Account, Principal: Principal{Account: &ref}, Bundle: s.info.Bundle}
	v.principals[s.Account].roles.set(0, RoleAdmin)
	return nil
}

func validVaultKind(k VaultKind) bool {
	switch k {
	case VaultPersonal, VaultShared, VaultSecrets:
		return true
	default:
		return false
	}
}

// checkOwner checks the owner rules of VL-1 and the presence of org_ref (VL-7).
func (v *VaultLog) checkOwner(e *Entry, b *VaultGenesisBody, s resolved) error {
	if b.Owner.Account == nil {
		return v.checkOrgOwner(e, b, s)
	}
	if b.Owner.Org != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if e.OrgRef != nil {
		return fail("VL-7", e.Seq, ErrMalformed)
	}
	if s.Account != b.Owner.Account.Account {
		return fail("VL-1", e.Seq, ErrUnauthorised)
	}
	if err := crypto.CheckPin(b.Owner.Account.Genesis, s.acct.GenesisKid()); err != nil {
		return &RuleError{Rule: "VL-1", Seq: e.Seq, Err: ErrUnauthorised, Cause: err}
	}
	if b.Kind != VaultPersonal {
		return nil
	}
	if pv, _ := s.acct.PersonalVault(); pv != v.id.ID {
		return fail("VL-1", e.Seq, ErrMalformed)
	}
	return nil
}

// checkOrgOwner checks VL-1 for org-owned vaults: org_ref present, signer owner or admin of the org there.
func (v *VaultLog) checkOrgOwner(e *Entry, b *VaultGenesisBody, s resolved) error {
	if b.Owner.Org == nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if b.Kind == VaultPersonal {
		return fail("VL-1", e.Seq, ErrMalformed)
	}
	o, err := v.checkOrgRef(e, *b.Owner.Org)
	if err != nil {
		return err
	}
	switch o.roleAt(s.Account, e.OrgRef.Seq) {
	case OrgOwner, OrgAdmin:
		return bound("SR-5", e.Seq, o.members[s.Account].Ref, s.acct)
	default:
		return fail("VL-1", e.Seq, ErrUnauthorised)
	}
}

// bound checks SR-5 for an account that holds a role in the vault (an admin signer or a writer): its account log
// has the genesis kid of its grant, or of the creator in the genesis. Only accounts hold write or admin (MK-3).
// A principal without an account reference (a machine, or no principal at all) is unauthorised rather than a nil
// dereference: VL-3 keeps a principal's kind, so this does not happen with a validated log, but the check does not
// depend on it.
func (v *VaultLog) bound(seq uint64, account ID, acct *AccountLog) error {
	p, ok := v.principals[account]
	if !ok || p.Principal.Account == nil {
		return fail("SR-5", seq, ErrUnauthorised)
	}
	return bound("SR-5", seq, *p.Principal.Account, acct)
}

// checkOrgRef checks VL-7: org_ref present, non-decreasing, a position of the validated org log.
func (v *VaultLog) checkOrgRef(e *Entry, org OrgRef) (*OrgLog, error) {
	if e.OrgRef == nil {
		return nil, fail("VL-7", e.Seq, ErrMalformed)
	}
	if e.OrgRef.Seq < v.orgRef.Seq {
		return nil, fail("VL-7", e.Seq, ErrMalformed)
	}
	o, err := v.signers.res.Org(org)
	if err != nil {
		return nil, &RuleError{Rule: "VL-7", Seq: e.Seq, Err: orgRefusal(err), Cause: err}
	}
	if err := o.usableAt(*e.OrgRef); err != nil {
		return nil, err
	}
	return o, nil
}

// orgRefusal classifies an org log the resolver does not hand out (VL-7): one that waits for an anchor (AN-1) makes
// the entry wait as well, because the org state it references may not be used yet (ErrAnchorPending, not a reason
// to distrust the vault log); every other failure leaves the signer unauthorised.
func orgRefusal(err error) Error {
	if errors.Is(err, ErrAnchorPending) {
		return ErrAnchorPending
	}
	return ErrUnauthorised
}

// applyNext validates and applies a non-genesis entry.
func (v *VaultLog) applyNext(e *Entry, s resolved) error {
	o, err := v.checkNextOrgRef(e)
	if err != nil {
		return err
	}
	if err := v.checkTypeAllowed(e); err != nil {
		return err
	}
	prev := e.Seq - 1
	if v.roleAt(s.Account, prev) != RoleAdmin {
		return fail("SR-4", e.Seq, ErrUnauthorised)
	}
	if err := v.bound(e.Seq, s.Account, s.acct); err != nil {
		return err
	}
	switch e.Type {
	case TypeGrant:
		return v.grant(e, o)
	case TypeSetRole:
		return v.setRole(e, s)
	case TypeRevoke:
		return v.revoke(e, s)
	case TypeRotate:
		return v.rotate(e, s)
	case TypeBreakGlass:
		return v.breakGlass(e, o)
	case TypeEndBreakGlass:
		return v.endBreakGlass(e)
	case TypeResolveFork:
		return v.resolveFork(e)
	default: // TypeAnchor, checked by checkTypeAllowed
		return v.anchor(e, s)
	}
}

// checkNextOrgRef checks VL-7 for non-genesis entries.
func (v *VaultLog) checkNextOrgRef(e *Entry) (*OrgLog, error) {
	org := v.genesis.Owner.Org
	if org == nil {
		return nil, checkNoOrgRef(e)
	}
	return v.checkOrgRef(e, *org)
}

func checkNoOrgRef(e *Entry) error {
	if e.OrgRef != nil {
		return fail("VL-7", e.Seq, ErrMalformed)
	}
	return nil
}

// checkTypeAllowed checks LV-3 and VL-2 (personal vaults: only rotate and anchor after genesis).
func (v *VaultLog) checkTypeAllowed(e *Entry) error {
	switch e.Type {
	case TypeRotate, TypeAnchor:
		return nil
	case TypeGrant, TypeSetRole, TypeRevoke, TypeResolveFork:
		return v.notPersonal(e)
	case TypeBreakGlass, TypeEndBreakGlass:
		return v.orgOwned(e)
	default:
		return fail("LV-3", e.Seq, ErrMalformed)
	}
}

func (v *VaultLog) notPersonal(e *Entry) error {
	if v.genesis.Kind == VaultPersonal {
		return fail("VL-2", e.Seq, ErrMalformed)
	}
	return nil
}

func validRole(r Role) bool {
	switch r {
	case RoleRead, RoleWrite, RoleAdmin:
		return true
	default:
		return false
	}
}

// grant validates and applies grant (VL-3).
func (v *VaultLog) grant(e *Entry, o *OrgLog) error {
	var b GrantBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	id, ok := b.Principal.ID()
	if !ok {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if !validRole(b.Role) {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	cur := e.Seq - 1
	if v.roleAt(id, cur) != RoleNone {
		return fail("VL-3", e.Seq, ErrMalformed)
	}
	if ep, _ := v.epochs.at(cur); b.Epoch != ep {
		return fail("VL-3", e.Seq, ErrMalformed)
	}
	if err := v.checkGrantee(e, &b, o); err != nil {
		return err
	}
	if err := v.checkTemporary(e, &b); err != nil {
		return err
	}
	p, ok := v.principals[id]
	if !ok {
		p = &VaultPrincipal{ID: id}
		v.principals[id] = p
	} else if (p.Principal.Account == nil) != (b.Principal.Account == nil) {
		return fail("VL-3", e.Seq, ErrMalformed) // a principal keeps its kind (account or machine)
	}
	p.Principal = b.Principal
	p.Bundle = b.Bundle.B
	p.Until = b.Until
	p.untils.set(e.Seq, b.Until)
	p.roles.set(e.Seq, b.Role)
	v.granted(e.Seq, id, b.Request)
	return nil
}

// checkGrantee checks the principal-specific rules of VL-3 and MK-3.
func (v *VaultLog) checkGrantee(e *Entry, b *GrantBody, o *OrgLog) error {
	if b.Principal.Account == nil {
		return checkMachineRole(e, b.Role)
	}
	ref := *b.Principal.Account
	acct, err := v.resolveRef(e, "VL-3", ref)
	if err != nil {
		return err
	}
	if !acct.HasIdentity(b.Bundle.B.Kid()) {
		// A later entry of the account's log may still bring this identity: the next position is named as missing.
		next := LogRef{Seq: acct.Len()}
		return &RuleError{Rule: "VL-3", Seq: e.Seq, Err: ErrMalformed, Cause: &BeyondError{Log: acct.id, Ref: next}}
	}
	if o == nil {
		return nil
	}
	return orgMember(e, "VL-3", o, ref, acct)
}

// resolveRef resolves the account log of an AccountRef named by an entry and checks its genesis kid (PN-3).
func (v *VaultLog) resolveRef(e *Entry, rule string, ref AccountRef) (*AccountLog, error) {
	acct, err := v.signers.res.Account(ref.Account)
	if err != nil {
		return nil, &RuleError{Rule: rule, Seq: e.Seq, Err: ErrUnauthorised, Cause: err}
	}
	if err := crypto.CheckPin(ref.Genesis, acct.GenesisKid()); err != nil {
		return nil, &RuleError{Rule: rule, Seq: e.Seq, Err: ErrUnauthorised, Cause: err}
	}
	return acct, nil
}

// orgMember checks that an account is a member of the org at org_ref whose account log has the genesis kid of its
// membership (SR-5).
func orgMember(e *Entry, rule string, o *OrgLog, ref AccountRef, acct *AccountLog) error {
	if o.roleAt(ref.Account, e.OrgRef.Seq) == OrgNone {
		return fail(rule, e.Seq, ErrUnauthorised)
	}
	return bound(rule, e.Seq, o.members[ref.Account].Ref, acct)
}

// checkMachineRole enforces MK-3: machines hold role read only.
func checkMachineRole(e *Entry, r Role) error {
	if r != RoleRead {
		return fail("MK-3", e.Seq, ErrMalformed)
	}
	return nil
}

// setRole validates and applies a vault set-role (VL-4).
func (v *VaultLog) setRole(e *Entry, s resolved) error {
	var b VaultSetRoleBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if !validRole(b.Role) {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	p, err := v.activePrincipal(e, b.Principal)
	if err != nil {
		return err
	}
	if p.Principal.Machine != nil {
		if err := checkMachineRole(e, b.Role); err != nil {
			return err
		}
	}
	if err := checkTemporaryRole(e, p.Until, b.Role); err != nil {
		return err
	}
	if err := v.adminRemains(e, b.Principal, b.Role); err != nil {
		return err
	}
	if err := v.bind(e, b.Head); err != nil {
		return err
	}
	p.roles.set(e.Seq, b.Role)
	v.dropRights(s, b.Principal, b.Role)
	return nil
}

// dropRights clears AN-1 obligations of a principal whose admin rights another principal removed.
func (v *VaultLog) dropRights(s resolved, target ID, r Role) {
	if r == RoleAdmin {
		return
	}
	if target == s.Account {
		return
	}
	v.anchors.revoked(target, []resolved{s})
}

// anchor validates an anchor (§7) with its release list (AN-4): principals admitted to the vault that are not admin
// after seq − 1. The anchor clears their AN-1 obligations; SR-4 makes the signer an admin.
func (v *VaultLog) anchor(e *Entry, s resolved) error {
	var b VaultAnchorBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	admitted := func(id ID) bool { _, ok := v.principals[id]; return ok }
	anchors := func(id ID) bool { return v.roleAt(id, e.Seq-1) == RoleAdmin }
	if err := checkRelease(e, b.Release, admitted, anchors); err != nil {
		return err
	}
	if err := v.bind(e, b.Head); err != nil {
		return err
	}
	for _, id := range b.Release {
		v.anchors.revoked(id, []resolved{s})
	}
	return nil
}

// Waiting returns the objects of the copy that wait for the anchor of a principal that is not admin after the copy's
// last entry and therefore cannot anchor: an admin may release them (AN-4).
func (v *VaultLog) Waiting() []Waiting {
	last := v.Len() - 1
	return v.anchors.waiting(func(id ID) bool { return v.roleAt(id, last) == RoleAdmin })
}

// activePrincipal returns an active principal (VL-4).
func (v *VaultLog) activePrincipal(e *Entry, id ID) (*VaultPrincipal, error) {
	if v.roleAt(id, e.Seq-1) == RoleNone {
		return nil, fail("VL-4", e.Seq, ErrMalformed)
	}
	return v.principals[id], nil
}

// adminRemains checks VL-4: after giving principal id role r, at least one admin remains.
func (v *VaultLog) adminRemains(e *Entry, id ID, r Role) error {
	if r == RoleAdmin {
		return nil
	}
	for _, p := range v.activeAt(e.Seq - 1) {
		if p.ID == id {
			continue
		}
		if p.RoleAt(e.Seq-1) == RoleAdmin {
			return nil
		}
	}
	return fail("VL-4", e.Seq, ErrMalformed)
}

// revoke validates and applies revoke (VL-4).
func (v *VaultLog) revoke(e *Entry, s resolved) error {
	var b RevokeBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	p, err := v.activePrincipal(e, b.Principal)
	if err != nil {
		return err
	}
	if err := v.adminRemains(e, b.Principal, RoleNone); err != nil {
		return err
	}
	if err := v.bind(e, b.Head); err != nil {
		return err
	}
	p.roles.set(e.Seq, RoleNone)
	v.pendingRot.set(e.Seq, true)
	v.dropRights(s, b.Principal, RoleNone)
	return nil
}

// resolveFork validates and applies a vault-log resolve-fork (VL-10, FR-7): it sets a pending rotation.
func (v *VaultLog) resolveFork(e *Entry) error {
	var b VaultResolveForkBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if err := v.checkAbandoned(e, b.Abandoned, "VL-10"); err != nil {
		return err
	}
	if err := v.bind(e, b.Head); err != nil {
		return err
	}
	v.pendingRot.set(e.Seq, true)
	return nil
}

// rotate validates and applies a vault rotate (VL-5).
func (v *VaultLog) rotate(e *Entry, s resolved) error {
	var b VaultRotateBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if b.Envelopes == nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	cur := e.Seq - 1
	ep, _ := v.epochs.at(cur)
	if b.Epoch != ep+1 {
		return fail("VL-5", e.Seq, ErrMalformed)
	}
	var want []ID
	for _, p := range v.activeAt(cur) {
		if p.ID != s.Account {
			want = append(want, p.ID)
		}
	}
	if len(b.Envelopes) != len(want) {
		return fail("VL-5", e.Seq, ErrMalformed)
	}
	for i, env := range b.Envelopes {
		if env.Principal != want[i] {
			return fail("VL-5", e.Seq, ErrMalformed)
		}
	}
	if err := v.bind(e, b.Head); err != nil {
		return err
	}
	v.tkCommits = append(v.tkCommits, b.TKCommit)
	v.epochs.set(e.Seq, b.Epoch)
	v.pendingRot.set(e.Seq, false)
	return nil
}

// TK is a vault key with its epoch.
type TK struct {
	Epoch uint64
	Key   crypto.Secret
}

// OpenTK opens a TK envelope addressed to principal that the entry with hash entry references (SC-6, TK-3, VL-6):
// the entry must be a usable grant or rotate of the validated log that names the principal and H(envelope); the
// envelope must come from the identity that signed the entry and carry the expected ctx. Binding failures are
// ErrEnvelope; a TK that does not match tk_commit of its epoch is ErrTKCommit.
func (v *VaultLog) OpenTK(recipient *crypto.AuthorityKeys, principal ID, entry Hash, envelope []byte) ([]TK, error) {
	seq, ok := v.Find(entry)
	if !ok {
		return nil, fail("VL-6", 0, ErrEnvelope)
	}
	if err := usable(&v.chain, &v.anchors, LogRef{Seq: seq, Hash: entry}); err != nil {
		return nil, err
	}
	ref, epoch, onlyLast, ok := v.envelopeRef(seq, principal)
	if !ok {
		return nil, fail("VL-6", seq, ErrEnvelope)
	}
	if HashOf(envelope) != ref {
		return nil, fail("SC-6", seq, ErrEnvelope)
	}
	pt, err := crypto.SCOpen(recipient, v.senders[seq], TKContextBytes(v.id.ID, epoch, principal), envelope)
	if err != nil {
		return nil, &RuleError{Rule: "VL-6", Seq: seq, Err: ErrEnvelope, Cause: err}
	}
	return v.checkTKs(seq, pt, epoch, onlyLast)
}

// envelopeRef returns the envelope hash and epoch that the entry at seq references for principal; onlyLast is set
// for rotate envelopes, which carry only the new epoch (VL-5).
func (v *VaultLog) envelopeRef(seq uint64, principal ID) (Hash, uint64, bool, bool) {
	e := v.entries[seq]
	switch e.Type {
	case TypeGrant:
		b := CheckedBody[GrantBody](e.Body)
		id, _ := b.Principal.ID()
		if id != principal {
			return Hash{}, 0, false, false
		}
		return b.Envelope, b.Epoch, false, true
	case TypeRotate:
		b := CheckedBody[VaultRotateBody](e.Body)
		i := slices.IndexFunc(b.Envelopes, func(r EnvelopeRef) bool { return r.Principal == principal })
		if i < 0 {
			return Hash{}, 0, false, false
		}
		return b.Envelopes[i].Envelope, b.Epoch, true, true
	default:
		return Hash{}, 0, false, false
	}
}

// checkTKs decodes a TK payload and checks the epoch range (TK-3) and every tk_commit (VL-6).
func (v *VaultLog) checkTKs(seq uint64, pt []byte, epoch uint64, onlyLast bool) ([]TK, error) {
	var p TKPayload
	if err := cbor.Unmarshal(pt, &p); err != nil {
		return nil, fail("TK-3", seq, ErrEnvelope)
	}
	n := uint64(len(p.TKs))
	if n == 0 {
		return nil, fail("TK-3", seq, ErrEnvelope)
	}
	if p.First > epoch {
		return nil, fail("TK-3", seq, ErrEnvelope)
	}
	if epoch-p.First != n-1 {
		return nil, fail("TK-3", seq, ErrEnvelope)
	}
	if onlyLast {
		if n != 1 {
			return nil, fail("VL-5", seq, ErrEnvelope)
		}
	}
	out := make([]TK, 0, n)
	for i, tk := range p.TKs {
		ep := p.First + uint64(i)
		if !SameCommit(TKCommit(v.id.ID, ep, tk), v.tkCommits[ep]) {
			return nil, fail("VL-6", seq, ErrTKCommit)
		}
		out = append(out, TK{Epoch: ep, Key: tk})
	}
	return out, nil
}

// CheckTK checks a TK from the owner's keyring (TK-2) against tk_commit of its epoch.
func (v *VaultLog) CheckTK(epoch uint64, tk crypto.Secret) error {
	c, ok := v.TKCommit(epoch)
	if !ok {
		return fail("TK-1", 0, ErrTKCommit)
	}
	if !SameCommit(TKCommit(v.id.ID, epoch, tk), c) {
		return fail("TK-1", 0, ErrTKCommit)
	}
	return nil
}

// PersonalRotationPending reports whether the personal vault has not yet reached the personal epoch the account log
// demands after a rotate (AL-6, "rotation pending").
func PersonalRotationPending(account *AccountLog, vault *VaultLog) bool {
	_, want := account.PersonalVault()
	return vault.Epoch() < want
}

func compareID(a, b ID) int { return bytes.Compare(a[:], b[:]) }
