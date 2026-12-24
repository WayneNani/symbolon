package logs

import (
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Org-log entry types (03 §6). "genesis", "set-role" and "anchor" are shared with other log kinds.
const (
	TypeAddMember    = "add-member"
	TypeRemoveMember = "remove-member"
	TypeSetGroup     = "set-group"
	TypeDeleteGroup  = "delete-group"
	TypeSetThreshold = "set-threshold"
	TypeSetPolicy    = "set-policy"
	TypeSetCA        = "set-ca"
)

// OrgRole is the role of an org member. OrgNone marks a non-member.
type OrgRole string

// Org roles.
const (
	OrgNone   OrgRole = ""
	OrgOwner  OrgRole = "owner"
	OrgAdmin  OrgRole = "admin"
	OrgMember OrgRole = "member"
)

// Admin reports whether the role is owner or admin, the roles that administer the org (03 OL-6).
func (r OrgRole) Admin() bool {
	switch r {
	case OrgOwner, OrgAdmin:
		return true
	default:
		return false
	}
}

// OrgGenesisBody is the body of an org-log genesis.
type OrgGenesisBody struct {
	Org       ID         `cbor:"org"`
	Owner     AccountRef `cbor:"owner"`
	Threshold uint64     `cbor:"threshold"`
}

// AddMemberBody is the body of add-member. CACert is phase 3 and rejected with ErrNotSupported.
type AddMemberBody struct {
	Member AccountRef `cbor:"member"`
	Role   OrgRole    `cbor:"role"`
	CACert []byte     `cbor:"ca_cert,omitempty"`
}

// RemoveMemberBody is the body of remove-member.
type RemoveMemberBody struct {
	Member ID `cbor:"member"`
}

// OrgSetRoleBody is the body of an org-log set-role.
type OrgSetRoleBody struct {
	Member ID      `cbor:"member"`
	Role   OrgRole `cbor:"role"`
}

// SetGroupBody is the body of set-group. Members and Managers must not be nil.
type SetGroupBody struct {
	Group    ID   `cbor:"group"`
	Members  []ID `cbor:"members"`
	Managers []ID `cbor:"managers"`
}

// DeleteGroupBody is the body of delete-group.
type DeleteGroupBody struct {
	Group ID `cbor:"group"`
}

// Proposal is the structure quorum signatures cover (03 §8). Time is the entry's time, chosen by the proposer, so
// that a relayed entry cannot be varied by the server (QU-1, 13 QR-9); V and G are the entry's format version and
// generation, for the same reason (13 QR-8: a quorum entry has no other signature that covers them).
type Proposal struct {
	V        uint64  `cbor:"v"`
	G        uint64  `cbor:"g"`
	Log      LogID   `cbor:"log"`
	Type     string  `cbor:"type"`
	Body     RawCBOR `cbor:"body"`
	Base     LogRef  `cbor:"base"`
	Proposal ID      `cbor:"proposal"`
	Expiry   uint64  `cbor:"expiry"`
	Time     uint64  `cbor:"time"`
}

type quorumSigned struct {
	Proposal Proposal `cbor:"proposal"`
	Signer   Signer   `cbor:"signer"`
}

// QuorumLabel is the signature label of quorum signatures.
const QuorumLabel = "quorum"

// NewProposal returns the proposal of a quorum change at base (13 QR-3) with the format version a writer gives its
// entry (EV-1) and the current generation.
func NewProposal(log LogID, typ string, body []byte, base LogRef, id ID, expiry, time uint64) *Proposal {
	return &Proposal{V: entryVersion(log.Kind, typ, body), G: crypto.Generation, Log: log, Type: typ, Body: body,
		Base: base, Proposal: id, Expiry: expiry, Time: time}
}

// ProposalOf reconstructs the proposal of a quorum entry (QU-1): the entry's v and g, base = {seq − 1, prev}, the
// entry's time, and the id and expiry of its proposal field (zero if absent).
func ProposalOf(e *Entry) Proposal {
	p := Proposal{V: e.V, G: e.G, Log: e.Log, Type: e.Type, Body: e.Body, Base: LogRef{Seq: e.Seq - 1}, Time: e.Time}
	if e.Prev != nil {
		p.Base.Hash = *e.Prev
	}
	if e.Proposal != nil {
		p.Proposal, p.Expiry = e.Proposal.ID, e.Proposal.Expiry
	}
	return p
}

// Message returns CBOR({proposal, signer}), the message of the quorum signature of signer element s (QU-1).
func (p *Proposal) Message(s Signer) []byte {
	return mustMarshal(quorumSigned{Proposal: *p, Signer: s})
}

// QuorumMessage returns CBOR({proposal, signer}) for a quorum entry and one signer element (QU-1). The entry's seq,
// prev and proposal fields must be set.
func QuorumMessage(e *Entry, s Signer) []byte {
	p := ProposalOf(e)
	return p.Message(s)
}

// SignQuorum returns a copy of a quorum entry with the quorum signature of keys for signer element s added.
func SignQuorum(e *Entry, keys *crypto.AuthorityKeys, s Signer) *Entry {
	out := e.WithSigs(e.Sigs)
	out.Sigs = append(out.Sigs, SignerSig{Kid: keys.Kid(), Sig: Sig{S: mustSign(keys, QuorumLabel, QuorumMessage(e, s))}})
	sortSigs(out.Sigs)
	return out
}

// OrgMemberState is a member of an org with its role history.
type OrgMemberState struct {
	Ref     AccountRef
	AddedBy []ID // accounts whose signatures established the membership (OL-4)
	roles   history[OrgRole]
}

// RoleAt returns the member's role in the state after entry s.
func (m *OrgMemberState) RoleAt(s uint64) OrgRole {
	r, _ := m.roles.at(s)
	return r
}

// Group is a group of org members (OL-3).
type Group struct {
	ID       ID
	Members  []ID
	Managers []ID
	SetBy    []ID // accounts whose signatures set the group (OL-4)
}

// OrgLog is a client's validated copy of an org log (03 §6).
type OrgLog struct {
	chain
	signers    signerSet
	anchors    anchors
	owner      AccountRef
	members    map[ID]*OrgMemberState
	groups     map[ID]*history[*Group]
	proposals  map[ID]bool
	thresholds history[uint64]
	policies   history[*Policy]
}

// NewOrgLog returns an empty copy of the org log of org.
func NewOrgLog(org ID, res Resolver) *OrgLog {
	return &OrgLog{
		chain:     newChain(LogID{Kind: KindOrg, ID: org}),
		signers:   newSignerSet(res),
		members:   map[ID]*OrgMemberState{},
		groups:    map[ID]*history[*Group]{},
		proposals: map[ID]bool{},
	}
}

// ReplayOrg validates entries from genesis (see ReplayVault for the error convention).
func ReplayOrg(org ID, res Resolver, entries []*Entry) (*OrgLog, error) {
	o := NewOrgLog(org, res)
	for _, e := range entries {
		if err := o.Append(e); err != nil {
			return o, err
		}
	}
	return o, o.Pending()
}

// Sync validates served entries against the copy and appends what extends it (FR-2, FR-6).
func (o *OrgLog) Sync(served []*Entry) error {
	fresh, fork, err := o.compare(served)
	if err != nil {
		return err
	}
	if fork != noFork {
		return fail("FR-6", uint64(fork), ErrFork) //nolint:gosec // G115: fork ≥ 0 here
	}
	for _, e := range fresh {
		if err := o.Append(e); err != nil {
			return err
		}
	}
	return o.Pending()
}

// Ref returns the OrgRef (org id and genesis entry hash). It is only meaningful after genesis.
func (o *OrgLog) Ref() OrgRef {
	var g Hash
	if o.Len() > 0 {
		g = o.hashes[0]
	}
	return OrgRef{Org: o.id.ID, Genesis: g}
}

// Owner returns the genesis owner.
func (o *OrgLog) Owner() AccountRef { return o.owner }

// Pending returns ErrAnchorPending if an object signed with a superseded identity is not anchored yet (AN-1).
func (o *OrgLog) Pending() error { return pendingErr(&o.anchors) }

// Head returns the last position whose state may be used.
func (o *OrgLog) Head() LogRef { return usableHead(&o.chain, &o.anchors) }

// usableAt checks that ref is a usable position (FR-2, AN-1).
func (o *OrgLog) usableAt(ref LogRef) error { return usable(&o.chain, &o.anchors, ref) }

// Member returns a member (current or former).
func (o *OrgLog) Member(id ID) (*OrgMemberState, bool) {
	m, ok := o.members[id]
	return m, ok
}

// RoleAt returns the role of an account in the state after position at.
func (o *OrgLog) RoleAt(account ID, at LogRef) (OrgRole, error) {
	if err := o.usableAt(at); err != nil {
		return OrgNone, err
	}
	return o.roleAt(account, at.Seq), nil
}

func (o *OrgLog) roleAt(account ID, s uint64) OrgRole {
	m, ok := o.members[account]
	if !ok {
		return OrgNone
	}
	return m.RoleAt(s)
}

// Members returns the members at Head, sorted by account id.
func (o *OrgLog) Members() []*OrgMemberState {
	s := o.Head().Seq
	var out []*OrgMemberState
	for _, m := range o.members {
		if m.RoleAt(s) != OrgNone {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b *OrgMemberState) int { return compareID(a.Ref.Account, b.Ref.Account) })
	return out
}

// Groups returns the groups at Head, sorted by id.
func (o *OrgLog) Groups() []*Group {
	var out []*Group
	for id := range o.groups {
		if g, ok := o.Group(id); ok {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b *Group) int { return compareID(a.ID, b.ID) })
	return out
}

// Group returns a group at Head.
func (o *OrgLog) Group(id ID) (*Group, bool) { return o.groupAt(id, o.Head().Seq) }

func (o *OrgLog) groupAt(id ID, s uint64) (*Group, bool) {
	h, ok := o.groups[id]
	if !ok {
		return nil, false
	}
	g, _ := h.at(s)
	return g, g != nil
}

// Anchored checks OL-4 for a member: the org's genesis owner and every account whose signature established the
// membership must be pinned; otherwise no key material may be sent (ErrUnauthorised).
func (o *OrgLog) Anchored(member ID, pinned func(ID) bool) error {
	m, ok := o.members[member]
	if !ok {
		return fail("OL-4", 0, ErrUnauthorised)
	}
	if !pinned(o.owner.Account) {
		return fail("OL-4", 0, ErrUnauthorised)
	}
	return allPinned(m.AddedBy, pinned)
}

// GroupAnchored checks OL-4 for a group expansion: the members must be anchored and the accounts that set the group
// pinned.
func (o *OrgLog) GroupAnchored(group ID, pinned func(ID) bool) error {
	g, ok := o.Group(group)
	if !ok {
		return fail("OL-4", 0, ErrUnauthorised)
	}
	if err := allPinned(g.SetBy, pinned); err != nil {
		return err
	}
	for _, m := range g.Members {
		if err := o.Anchored(m, pinned); err != nil {
			return err
		}
	}
	return nil
}

func allPinned(ids []ID, pinned func(ID) bool) error {
	for _, id := range ids {
		if !pinned(id) {
			return fail("OL-4", 0, ErrUnauthorised)
		}
	}
	return nil
}

// Append validates the next entry (LV-1…LV-9, SR-2…SR-5, OL-1…OL-7, QU-1…QU-3) and applies it.
func (o *OrgLog) Append(e *Entry) error {
	if err := o.admit(e); err != nil {
		return err
	}
	if e.OrgRef != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	rs, err := o.signers.resolve(e)
	if err != nil {
		return err
	}
	if e.Seq == 0 {
		err = o.genesis(e, rs)
	} else {
		err = o.applyNext(e, rs)
	}
	if err != nil {
		return err
	}
	o.signers.commit(rs)
	o.anchors.observe(e.Seq, rs)
	o.push(e, e.Hash())
	return nil
}

// genesis validates and applies the org genesis (OL-1).
func (o *OrgLog) genesis(e *Entry, rs []resolved) error {
	if e.Type != TypeGenesis {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if e.Proposal != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	var b OrgGenesisBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if b.Org != o.id.ID {
		return fail("OL-1", e.Seq, ErrMalformed)
	}
	if b.Threshold != 1 {
		return fail("OL-2", e.Seq, ErrMalformed)
	}
	if len(rs) != 1 {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	if rs[0].Account != b.Owner.Account {
		return fail("OL-1", e.Seq, ErrUnauthorised)
	}
	if err := crypto.CheckPin(b.Owner.Genesis, rs[0].acct.GenesisKid()); err != nil {
		return &RuleError{Rule: "OL-1", Seq: e.Seq, Err: ErrUnauthorised, Cause: err}
	}
	if err := verifyAll(e, rs); err != nil {
		return err
	}
	o.owner = b.Owner
	o.thresholds.set(0, 1)
	o.policies.set(0, DefaultPolicy())
	m := &OrgMemberState{Ref: b.Owner, AddedBy: []ID{b.Owner.Account}}
	m.roles.set(0, OrgOwner)
	o.members[b.Owner.Account] = m
	return nil
}

// orgOp is the decoded effect of a non-genesis org entry.
type orgOp struct {
	quorum  bool
	manager *Group // non-nil if a manager of this group may sign instead of an owner or admin
	apply   func(rs []resolved)
}

// applyNext validates and applies a non-genesis org entry.
func (o *OrgLog) applyNext(e *Entry, rs []resolved) error {
	op, err := o.decodeOp(e)
	if err != nil {
		return err
	}
	if err := o.checkSigners(e, rs, op); err != nil {
		return err
	}
	op.apply(rs)
	return nil
}

// decodeOp decodes and checks a non-genesis entry against the state (OL-2, OL-3, OL-6).
func (o *OrgLog) decodeOp(e *Entry) (orgOp, error) {
	switch e.Type {
	case TypeAddMember:
		return o.addMember(e)
	case TypeRemoveMember:
		return o.removeMember(e)
	case TypeSetRole:
		return o.setRole(e)
	case TypeSetGroup:
		return o.setGroup(e)
	case TypeDeleteGroup:
		return o.deleteGroup(e)
	case TypeAnchor:
		return o.anchor(e)
	case TypeSetThreshold:
		return o.setThreshold(e)
	case TypeSetPolicy:
		return o.setPolicy(e)
	case TypeResolveFork:
		return o.resolveFork(e)
	case TypeSetCA:
		return orgOp{}, fail("OC-2", e.Seq, ErrNotSupported)
	default:
		return orgOp{}, fail("LV-3", e.Seq, ErrMalformed)
	}
}

// checkSigners checks LV-3 (proposal exactly for quorum types), LV-6, SR-4, QU-1…QU-3 and LV-5.
func (o *OrgLog) checkSigners(e *Entry, rs []resolved, op orgOp) error {
	if op.quorum {
		return o.checkQuorum(e, rs)
	}
	if e.Proposal != nil {
		return fail("LV-3", e.Seq, ErrMalformed)
	}
	if len(rs) != 1 {
		return fail("LV-6", e.Seq, ErrUnauthorised)
	}
	if !o.mayManage(e, rs[0].Account, op.manager) {
		return fail("SR-4", e.Seq, ErrUnauthorised)
	}
	if err := o.boundAll(e, rs); err != nil {
		return err
	}
	return verifyAll(e, rs)
}

// mayManage reports whether account is owner or admin after seq − 1, or a manager of g.
func (o *OrgLog) mayManage(e *Entry, account ID, g *Group) bool {
	if o.isAdmin(account, e.Seq-1) {
		return true
	}
	if g == nil {
		return false
	}
	return slices.Contains(g.Managers, account)
}

// boundAll checks SR-5 for the signers of a non-genesis entry: each is a member (the role checks before ensure it)
// whose account log has the genesis kid of its membership (add-member, or the genesis owner).
func (o *OrgLog) boundAll(e *Entry, rs []resolved) error {
	for _, r := range rs {
		if err := bound("SR-5", e.Seq, o.members[r.Account].Ref, r.acct); err != nil {
			return err
		}
	}
	return nil
}

func (o *OrgLog) isAdmin(account ID, s uint64) bool {
	switch o.roleAt(account, s) {
	case OrgOwner, OrgAdmin:
		return true
	default:
		return false
	}
}

// checkQuorum checks a quorum entry (QU-1…QU-3): a proposal field, a fresh proposal id, signers that are distinct
// owners or admins after seq − 1 (distinct accounts: LV-3 in resolve) and at least the threshold in that state.
func (o *OrgLog) checkQuorum(e *Entry, rs []resolved) error {
	if e.Proposal == nil {
		return fail("QU-1", e.Seq, ErrMalformed)
	}
	if o.proposals[e.Proposal.ID] {
		return fail("QU-3", e.Seq, ErrMalformed)
	}
	for _, r := range rs {
		if !o.isAdmin(r.Account, e.Seq-1) {
			return fail("QU-2", e.Seq, ErrUnauthorised)
		}
	}
	if uint64(len(rs)) < o.thresholdAt(e.Seq-1) {
		return fail("QU-2", e.Seq, ErrUnauthorised)
	}
	if err := o.boundAll(e, rs); err != nil {
		return err
	}
	for _, r := range rs {
		if err := verifyLabel(e, QuorumLabel, QuorumMessage(e, r.Signer), r.sig, r.info.Bundle); err != nil {
			return err
		}
	}
	o.proposals[e.Proposal.ID] = true
	return nil
}

func validMemberRole(r OrgRole) bool {
	switch r {
	case OrgAdmin, OrgMember:
		return true
	default:
		return false
	}
}

// addMember decodes add-member (OL-6: quorum if the role is admin).
func (o *OrgLog) addMember(e *Entry) (orgOp, error) {
	var b AddMemberBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	if !validMemberRole(b.Role) {
		return orgOp{}, fail("LV-3", e.Seq, ErrMalformed)
	}
	if b.CACert != nil {
		return orgOp{}, fail("PN-5", e.Seq, ErrNotSupported)
	}
	if o.roleAt(b.Member.Account, e.Seq-1) != OrgNone {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	apply := func(rs []resolved) {
		m, ok := o.members[b.Member.Account]
		if !ok {
			m = &OrgMemberState{}
			o.members[b.Member.Account] = m
		}
		m.Ref = b.Member
		m.AddedBy = signerAccounts(rs)
		m.roles.set(e.Seq, b.Role)
	}
	return orgOp{quorum: b.Role == OrgAdmin, apply: apply}, nil
}

func signerAccounts(rs []resolved) []ID {
	out := make([]ID, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Account)
	}
	return out
}

// removeMember decodes remove-member (OL-2; quorum if the member is owner or admin). Groups drop the member.
func (o *OrgLog) removeMember(e *Entry) (orgOp, error) {
	var b RemoveMemberBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	cur := o.roleAt(b.Member, e.Seq-1)
	if cur == OrgNone {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	if err := o.ownerRemains(e, b.Member, OrgNone); err != nil {
		return orgOp{}, err
	}
	if err := o.adminsRemain(e, b.Member, OrgNone); err != nil {
		return orgOp{}, err
	}
	apply := func(rs []resolved) {
		o.members[b.Member].roles.set(e.Seq, OrgNone)
		o.pruneGroups(e.Seq, b.Member)
		o.dropRights(rs, b.Member)
	}
	return orgOp{quorum: o.isAdmin(b.Member, e.Seq-1), apply: apply}, nil
}

// dropRights clears AN-1 obligations of a member whose rights another member removed.
func (o *OrgLog) dropRights(rs []resolved, target ID) {
	if slices.ContainsFunc(rs, func(r resolved) bool { return r.Account == target }) {
		return
	}
	o.anchors.revoked(target, rs)
}

// anchor decodes anchor (§7) with its release list (AN-4): accounts admitted to the org that are neither owner nor
// admin after seq − 1. The anchor clears their AN-1 obligations; SR-4 makes the signer an owner or admin.
func (o *OrgLog) anchor(e *Entry) (orgOp, error) {
	var b AnchorBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	admitted := func(id ID) bool { _, ok := o.members[id]; return ok }
	anchors := func(id ID) bool { return o.isAdmin(id, e.Seq-1) }
	if err := checkRelease(e, b.Release, admitted, anchors); err != nil {
		return orgOp{}, err
	}
	return orgOp{apply: func(rs []resolved) {
		for _, id := range b.Release {
			o.anchors.revoked(id, rs)
		}
	}}, nil
}

// Waiting returns the objects of the copy that wait for the anchor of an account that is neither owner nor admin
// after the copy's last entry and therefore cannot anchor: an owner or admin may release them (AN-4).
func (o *OrgLog) Waiting() []Waiting {
	last := o.Len() - 1
	return o.anchors.waiting(func(id ID) bool { return o.isAdmin(id, last) })
}

// pruneGroups removes a former member from every group that lists it.
func (o *OrgLog) pruneGroups(seq uint64, member ID) {
	for id, h := range o.groups {
		g, ok := o.groupAt(id, seq-1)
		if !ok {
			continue
		}
		ng := *g
		ng.Members = slices.DeleteFunc(slices.Clone(g.Members), func(x ID) bool { return x == member })
		ng.Managers = slices.DeleteFunc(slices.Clone(g.Managers), func(x ID) bool { return x == member })
		h.set(seq, &ng)
	}
}

// ownerRemains checks OL-2: after member gets role r, at least one owner remains.
func (o *OrgLog) ownerRemains(e *Entry, member ID, r OrgRole) error {
	if r == OrgOwner {
		return nil
	}
	for id, m := range o.members {
		if id == member {
			continue
		}
		if m.RoleAt(e.Seq-1) == OrgOwner {
			return nil
		}
	}
	return fail("OL-2", e.Seq, ErrMalformed)
}

func validOrgRole(r OrgRole) bool {
	switch r {
	case OrgOwner, OrgAdmin, OrgMember:
		return true
	default:
		return false
	}
}

// setRole decodes an org set-role (always quorum, OL-2).
func (o *OrgLog) setRole(e *Entry) (orgOp, error) {
	var b OrgSetRoleBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	if !validOrgRole(b.Role) {
		return orgOp{}, fail("LV-3", e.Seq, ErrMalformed)
	}
	if o.roleAt(b.Member, e.Seq-1) == OrgNone {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	if err := o.ownerRemains(e, b.Member, b.Role); err != nil {
		return orgOp{}, err
	}
	if err := o.adminsRemain(e, b.Member, b.Role); err != nil {
		return orgOp{}, err
	}
	apply := func(rs []resolved) {
		o.members[b.Member].roles.set(e.Seq, b.Role)
		if b.Role == OrgMember {
			o.dropRights(rs, b.Member)
		}
	}
	return orgOp{quorum: true, apply: apply}, nil
}

// setGroup decodes set-group (OL-3): sorted, unique, current members; a manager of the existing group may sign if
// the managers do not change.
func (o *OrgLog) setGroup(e *Entry) (orgOp, error) {
	var b SetGroupBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	if b.Members == nil {
		return orgOp{}, fail("LV-3", e.Seq, ErrMalformed)
	}
	if b.Managers == nil {
		return orgOp{}, fail("LV-3", e.Seq, ErrMalformed)
	}
	if !o.currentSorted(e.Seq-1, b.Members) {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	if !o.currentSorted(e.Seq-1, b.Managers) {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	op := orgOp{}
	if old, ok := o.groupAt(b.Group, e.Seq-1); ok {
		if slices.Equal(old.Managers, b.Managers) {
			op.manager = old
		}
	}
	op.apply = func(rs []resolved) {
		h, ok := o.groups[b.Group]
		if !ok {
			h = &history[*Group]{}
			o.groups[b.Group] = h
		}
		h.set(e.Seq, &Group{ID: b.Group, Members: b.Members, Managers: b.Managers, SetBy: signerAccounts(rs)})
	}
	return op, nil
}

// currentSorted reports whether ids are strictly ascending and all current members after entry s.
func (o *OrgLog) currentSorted(s uint64, ids []ID) bool {
	for i, id := range ids {
		if i > 0 {
			if !idLess(ids[i-1], id) {
				return false
			}
		}
		if o.roleAt(id, s) == OrgNone {
			return false
		}
	}
	return true
}

// deleteGroup decodes delete-group.
func (o *OrgLog) deleteGroup(e *Entry) (orgOp, error) {
	var b DeleteGroupBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	if _, ok := o.groupAt(b.Group, e.Seq-1); !ok {
		return orgOp{}, fail("OL-3", e.Seq, ErrMalformed)
	}
	return orgOp{apply: func([]resolved) { o.groups[b.Group].set(e.Seq, nil) }}, nil
}

// resolveFork validates an org-log resolve-fork (OL-8).
func (o *OrgLog) resolveFork(e *Entry) (orgOp, error) {
	var b ResolveForkBody
	if err := decodeBody(e, &b); err != nil {
		return orgOp{}, err
	}
	err := o.checkAbandoned(e, b.Abandoned, "OL-8")
	return orgOp{quorum: true, apply: func([]resolved) {}}, err
}
