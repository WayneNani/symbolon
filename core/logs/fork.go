package logs

import (
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Fork resolution of org and vault logs (03 FR-6…FR-9, VL-10, OL-8, 05 §5.1). A client keeps a bounded copy of
// the last entries of each org and vault log up to its high-water mark (07 CS-16); its branch A is the served
// entries before the first differing seq f followed by the copy from f on. A served branch B replaces A only
// through an accepted resolution (FR-8) or, after an account switch, by dropping the own abandoned entries (FR-9).

// checkAbandoned checks the body of a resolve-fork in an org or vault log (VL-10, OL-8): 1 ≤ abandoned.seq ≤ seq,
// and an abandoned position before the entry is not a position of this log.
func (c *chain) checkAbandoned(e *Entry, rule string) error {
	var b ResolveForkBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	ab := b.Abandoned
	if ab.Seq == 0 {
		return fail(rule, e.Seq, ErrMalformed)
	}
	if ab.Seq > e.Seq {
		return fail(rule, e.Seq, ErrMalformed)
	}
	if c.Contains(ab) == nil {
		return fail(rule, e.Seq, ErrMalformed)
	}
	return nil
}

// Divergence compares a client's copy of a log (consecutive entries up to its mark, 07 CS-16) with a served log
// from genesis (FR-6). It returns the first seq at which they differ (an entry with another hash, or the end of the
// served log) and true, or false if the served log holds the whole copy. A fork that lies before the copy's first
// entry cannot be compared (the copy's first differing entry does not chain onto the served entry before it, or the
// genesis differs) and is ErrFork (rule FR-6); a served log whose seqs are not consecutive from 0 is ErrChain.
func Divergence(copied, served []*Entry) (uint64, bool, error) {
	for i, e := range served {
		if e.Seq != uint64(i) {
			return 0, false, fail("LV-2", e.Seq, ErrChain)
		}
	}
	for _, e := range copied {
		s := e.Seq
		if s < uint64(len(served)) {
			if served[s].Hash() == e.Hash() {
				continue
			}
		}
		// A later entry of the copy chains onto its predecessor, which the served log holds (07 CS-16): only the
		// first entry of the copy can fail this.
		return s, true, chainsOnto(e, served)
	}
	return 0, false, nil
}

// chainsOnto checks that the first entry of a copy, which differs from the served log, follows the served entry
// before it: otherwise the fork lies before the copy (FR-6).
// A differing genesis has no prev.
func chainsOnto(e *Entry, served []*Entry) error {
	if e.Seq > uint64(len(served)) {
		return fail("FR-6", e.Seq, ErrFork)
	}
	if e.Prev == nil {
		return fail("FR-6", e.Seq, ErrFork)
	}
	if *e.Prev != served[e.Seq-1].Hash() {
		return fail("FR-6", e.Seq, ErrFork)
	}
	return nil
}

// LogFork is a fork of an org or vault log as a client shows it before its user decides (FR-6, FR-8): the first
// differing seq, A's entries from there on (the copy), B's entry there (nil if B ends before it), the accounts whose
// rights A reduced, the accounts that hold rights on A's head but none on B's, and the restrictions of A that are
// not roles (vault logs: ended break-glass setups; org logs: a raised threshold, tightened policy keys, members and
// managers removed from groups).
type LogFork struct {
	Seq     uint64
	Own     []*Entry
	Served  *Entry
	Reduced []ID // A's head gives less than the state after f − 1: a lower role or (vault) an earlier until
	OnlyOwn []ID
	// Ended lists the responders whose break-glass setup, active after f − 1, A ended (15 BG-2: by end-breakglass
	// or by a grant to the responder), sorted (vault logs).
	Ended []ID
	// Threshold is A's quorum threshold at its head if A raised it above the one after f − 1, else 0 (org logs).
	Threshold uint64
	// Policy lists the policy keys in which A's head policy is stricter than the one after f − 1, or not comparable
	// with it, sorted (org logs, 13 PO-2).
	Policy []string
	// Groups lists the groups from which A removed members or managers that they had after f − 1 (org logs).
	Groups []GroupReduction
	// Underquorum lists B's quorum entries from f on that fewer owners or admins signed than A's raised Threshold
	// (org logs): B made them under its lower threshold. They are shown before the user decides, not refused.
	Underquorum []*Entry
	rights      map[ID]right   // A's rights at its head, for the accounts A's entries from Seq on changed
	threshold   uint64         // A's quorum threshold at its head (1 for vault logs)
	ended       map[ID]uint64  // responder → seq of the setup A ended (vault logs)
	policy      *SetPolicyBody // the body of A's last set-policy from Seq on (org logs; nil: none)
	groups      map[ID]*Group  // A's groups at its head that A's entries from Seq on set or deleted (nil: deleted)
}

// GroupReduction names the members and managers of a group that A removed (FR-8, org logs); both sorted.
type GroupReduction struct {
	Group    ID
	Members  []ID
	Managers []ID
}

// right is what FR-8 compares of an account's rights: its role rank and, in vault logs, the until of its grant (0:
// none, 15 TG-1).
type right struct {
	rank  int
	until uint64
}

// covers reports whether r gives at least the rights of o: a role at least as high and, for a role, an until that
// is not earlier (no until is later than any).
func (r right) covers(o right) bool {
	if o.rank > r.rank {
		return false
	}
	if o.rank == 0 {
		return true
	}
	return within(o.until, r.until)
}

// within reports whether access until u ends no later than access until limit (0: no end).
func within(u, limit uint64) bool {
	if limit == 0 {
		return true
	}
	if u == 0 {
		return false
	}
	return u <= limit
}

// branchView is what FR-8 needs of a replayed served branch B (VaultLog, OrgLog).
type branchView interface {
	base() *chain
	right(account ID, s uint64) right           // role rank and until in the state after s (rank 0: no role)
	holds(account ID, s uint64) bool            // whether the account has a role in the state after s
	adminRank() int                             // the lowest rank that may resolve
	thresholdAt(s uint64) uint64                // quorum threshold in the state after s (1 for vault logs)
	effect(e *Entry, fk *LogFork)               // applies a copy entry to A's head state in fk
	restrict(fk *LogFork)                       // records A's restrictions that are not roles, after the effects
	keeps(fk *LogFork, s uint64) bool           // whether the state after s keeps those restrictions (FR-8 (iv))
	signedAsRemoved(fk *LogFork, e *Entry) bool // whether e uses a right that A removed and that is not a role
}

// Fork compares the client's copy of this vault log with it (the replayed served branch B, FR-6). It returns the
// fork, or false if B holds the whole copy; an error if the fork lies before the copy (Divergence) or at genesis.
func (v *VaultLog) Fork(copied []*Entry) (*LogFork, bool, error) { return forkOf(v, copied) }

// Fork compares the client's copy of this org log with it (FR-6); see VaultLog.Fork.
func (o *OrgLog) Fork(copied []*Entry) (*LogFork, bool, error) { return forkOf(o, copied) }

// forkOf finds the fork of a copy against B and A's rights and restrictions at its head from the copy's entries
// (FR-8: they were validated when the client added them and are not replayed again).
func forkOf(b branchView, copied []*Entry) (*LogFork, bool, error) {
	c := b.base()
	f, forked, err := Divergence(copied, c.entries)
	if err != nil {
		return nil, false, err
	}
	if !forked {
		return nil, false, nil
	}
	own := copied[f-copied[0].Seq:]
	fk := &LogFork{Seq: f, Own: own, rights: map[ID]right{}, threshold: b.thresholdAt(f - 1),
		ended: map[ID]uint64{}, groups: map[ID]*Group{}}
	if e, ok := c.Entry(f); ok {
		fk.Served = e
	}
	for _, e := range own {
		b.effect(e, fk)
	}
	for _, id := range sortedKeys(fk.rights) {
		if !fk.rights[id].covers(b.right(id, f-1)) {
			fk.Reduced = append(fk.Reduced, id)
		}
	}
	b.restrict(fk)
	fk.OnlyOwn = onlyOwn(b, fk)
	return fk, true, nil
}

// Quorum returns the number of signers authorised after f − 1 that FR-8 (ii) requires of the resolve-fork: A's
// threshold at its head (1 for vault logs).
func (fk *LogFork) Quorum() uint64 { return fk.threshold }

// rightOf returns A's rights of an account as far as A's entries applied so far changed them, else its rights after
// f − 1 (the common prefix).
func (fk *LogFork) rightOf(b branchView, account ID) right {
	if r, ok := fk.rights[account]; ok {
		return r
	}
	return b.right(account, fk.Seq-1)
}

// onlyOwn returns the accounts that A's entries from the fork on gave a role at A's head or that signed one of
// them, and that hold no role at B's head.
func onlyOwn(b branchView, fk *LogFork) []ID {
	var ids []ID
	for id, r := range fk.rights {
		if r.rank == 0 { // ranks are ≥ 0 (validated roles)
			continue
		}
		ids = append(ids, id)
	}
	for _, e := range fk.Own {
		for _, s := range e.Signers {
			ids = append(ids, s.Account)
		}
	}
	slices.SortFunc(ids, compareID)
	head := b.base().Head().Seq
	var out []ID
	for _, id := range slices.Compact(ids) {
		if b.holds(id, head) {
			continue
		}
		out = append(out, id)
	}
	return out
}

func sortedKeys[V any](m map[ID]V) []ID {
	out := make([]ID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.SortFunc(out, compareID)
	return out
}

// Resolve checks that this vault log (the replayed served branch B) resolves the fork fk under FR-8 (i)…(iv) and
// returns the resolution. Otherwise it returns ErrFork (rule FR-8) and the caller keeps its copy.
func (v *VaultLog) Resolve(fk *LogFork) (Resolution, error) { return resolveOn(v, fk) }

// Resolve checks that this org log (the replayed served branch B) resolves the fork fk under FR-8; see
// VaultLog.Resolve.
func (o *OrgLog) Resolve(fk *LogFork) (Resolution, error) { return resolveOn(o, fk) }

// CanResolve checks, before a client asks its user and signs a resolve-fork for fk on this vault log (the replayed
// served branch B), whether account may sign one that FR-8 accepts and that B takes: it holds the resolving role
// after f − 1 (ii) and at B's head (the entry is appended there), and A did not reduce its rights (iii), so it holds
// the role on both branches. Otherwise it returns ErrFork (rule FR-8).
func (v *VaultLog) CanResolve(fk *LogFork, account ID) error { return canResolve(v, fk, account) }

// CanResolve checks whether account may sign a resolve-fork for fk on this org log; see VaultLog.CanResolve.
func (o *OrgLog) CanResolve(fk *LogFork, account ID) error { return canResolve(o, fk, account) }

func canResolve(b branchView, fk *LogFork, account ID) error {
	if b.right(account, fk.Seq-1).rank < b.adminRank() {
		return fail("FR-8", fk.Seq, ErrFork)
	}
	if b.right(account, b.base().Head().Seq).rank < b.adminRank() {
		return fail("FR-8", fk.Seq, ErrFork)
	}
	if slices.Contains(fk.Reduced, account) {
		return fail("FR-8", fk.Seq, ErrFork)
	}
	return nil
}

// resolveOn checks FR-8 against B:
//
//   - (i) B contains, at a seq ≥ f, a resolve-fork whose abandoned position is exactly A's entry at f;
//   - (ii) the signers of that entry that hold the resolving role after f − 1 number at least A's threshold at its
//     head (vault logs: its one signer is an admin there); that they still hold it at A's head follows from (iii),
//     which refuses a resolve-fork signed by an account A reduced;
//   - (iii) no entry of B from f on is signed by an account whose rights A reduced, nor (org logs) is a set-group
//     signed as manager of a group by an account A removed as its manager;
//   - (iv) no such account has more rights on B than at A's head, and every restriction of A that is not a role
//     holds on B (vault logs: the setups A ended are not active; org logs: the threshold is at least A's, every
//     policy key A tightened is at least as strict, the members and managers A removed from a group are not in it),
//     in the state after the first rotate after the resolve-fork and after every later entry (at B's head without
//     such a rotate; org logs have none).
func resolveOn(b branchView, fk *LogFork) (Resolution, error) {
	c := b.base()
	own := fk.Own[0].Ref()
	rf, ok := c.resolutionOf(own)
	if !ok {
		return Resolution{}, fail("FR-8", fk.Seq, ErrFork)
	}
	if err := fk.authorised(b, c.entries[rf]); err != nil {
		return Resolution{}, err
	}
	for _, e := range c.entries[fk.Seq:] {
		if fk.signedByReduced(e) {
			return Resolution{}, fail("FR-8", e.Seq, ErrFork)
		}
		if b.signedAsRemoved(fk, e) {
			return Resolution{}, fail("FR-8", e.Seq, ErrFork)
		}
	}
	for _, e := range c.entries[c.firstRotateAfter(rf):] {
		for _, id := range fk.Reduced {
			if !fk.rights[id].covers(b.right(id, e.Seq)) {
				return Resolution{}, fail("FR-8", e.Seq, ErrFork)
			}
		}
		if !b.keeps(fk, e.Seq) {
			return Resolution{}, fail("FR-8", e.Seq, ErrFork)
		}
	}
	return Resolution{Abandoned: own, Resolve: c.entries[rf].Ref()}, nil
}

// resolutionOf returns the seq of the first resolve-fork at or after ab.Seq (≤ the log's length) whose abandoned
// position is exactly ab. The body of every other entry type has other keys and does not decode into a
// ResolveForkBody (strict CBOR), so it never matches ab, whose hash is not zero.
func (c *chain) resolutionOf(ab LogRef) (uint64, bool) {
	for _, e := range c.entries[ab.Seq:] {
		var body ResolveForkBody
		_ = cbor.Unmarshal(e.Body, &body) // validated by replay (VL-10, OL-8)
		if body.Abandoned == ab {
			return e.Seq, true
		}
	}
	return 0, false
}

// firstRotateAfter returns the seq of the first rotate after seq s (< the log's length), or the seq of the last
// entry if there is none.
func (c *chain) firstRotateAfter(s uint64) uint64 {
	for _, e := range c.entries[s+1:] {
		if e.Type == TypeRotate {
			return e.Seq
		}
	}
	return c.Head().Seq
}

// authorised checks FR-8 (ii) for the resolve-fork e.
func (fk *LogFork) authorised(b branchView, e *Entry) error {
	n := uint64(0)
	for _, s := range e.Signers {
		if b.right(s.Account, fk.Seq-1).rank < b.adminRank() {
			continue
		}
		n++
	}
	if n < fk.threshold {
		return fail("FR-8", e.Seq, ErrFork)
	}
	return nil
}

// signedByReduced reports whether an account whose rights A reduced signed e (FR-8 (iii)).
func (fk *LogFork) signedByReduced(e *Entry) bool {
	for _, s := range e.Signers {
		if slices.Contains(fk.Reduced, s.Account) {
			return true
		}
	}
	return false
}

// CarryOver is what a resolver appends after its resolve-fork so that B keeps A's restrictions (FR-7): the role
// changes, and the restrictions that are not roles. Everything is empty when B already keeps them.
type CarryOver struct {
	// Roles are the accounts whose rights A reduced and that hold more on B's head, with the role A's head gives
	// them ("" for none: also when B's until of the account is later than A's, which only a revoke undoes).
	Roles []Carried
	// Ended are the responders whose setup A ended and that is still active at B's head: an end-breakglass each
	// (vault logs).
	Ended []ID
	// Groups are the set-group bodies that remove from B's groups the members and managers A removed (org logs).
	Groups []SetGroupBody
	// Threshold is A's raised threshold when B's head has a lower one: a set-threshold (org logs; 0: none).
	Threshold uint64
	// Policy is a set-policy body when B's head policy is less strict than A's in a key A tightened: B's policy
	// with those keys taken from A's (org logs; nil: none).
	Policy *SetPolicyBody
}

// Empty reports whether nothing needs to be carried over.
func (c CarryOver) Empty() bool {
	if len(c.Roles) > 0 {
		return false
	}
	if len(c.Ended) > 0 {
		return false
	}
	if len(c.Groups) > 0 {
		return false
	}
	if c.Threshold > 0 {
		return false
	}
	return c.Policy == nil
}

// Carry returns the carry-over a resolver appends after its resolve-fork on this vault log (FR-7): the role changes
// (Role values) and an end-breakglass for every setup A ended that is active at B's head; sorted by account.
func (v *VaultLog) Carry(fk *LogFork) CarryOver {
	out := CarryOver{Roles: carried(v, fk)}
	for i := range out.Roles {
		out.Roles[i].Role = string(vaultRoles[out.Roles[i].rank])
	}
	head := v.Head().Seq
	for _, r := range fk.Ended {
		if v.endedActive(fk, r, head) {
			out.Ended = append(out.Ended, r)
		}
	}
	return out
}

// Carry returns the carry-over of an org-log fork (see VaultLog.Carry): role changes (OrgRole values), the group
// changes, the policy and the threshold. A raised threshold needs A's quorum for the resolve-fork (Quorum), so
// B's admins carry it over with a separate set-threshold.
func (o *OrgLog) Carry(fk *LogFork) CarryOver {
	out := CarryOver{Roles: carried(o, fk)}
	var removed []ID
	for i := range out.Roles {
		out.Roles[i].Role = string(orgRoles[out.Roles[i].rank])
		if out.Roles[i].rank == 0 {
			removed = append(removed, out.Roles[i].Account)
		}
	}
	o.carryTeam(fk, removed, &out)
	return out
}

// Carried is one reduction of the abandoned branch that a resolution carries over (FR-7): the account and the role
// it holds at A's head ("" for none).
type Carried struct {
	Account ID
	Role    string
	rank    int
}

// carried returns the role carry-over: for every account A reduced that holds more at B's head, A's role, or none
// when B's until is later than A's (a set-role keeps the until, TG-2).
func carried(b branchView, fk *LogFork) []Carried {
	head := b.base().Head().Seq
	var out []Carried
	for _, id := range fk.Reduced {
		a, now := fk.rights[id], b.right(id, head)
		if a.covers(now) {
			continue
		}
		c := Carried{Account: id, rank: a.rank}
		if !within(now.until, a.until) {
			c.rank = 0
		}
		out = append(out, c)
	}
	return out
}

// vaultRoles and orgRoles order the roles of FR-8 (iii) by rank.
var (
	vaultRoles = []Role{RoleNone, RoleRead, RoleWrite, RoleAdmin}
	orgRoles   = []OrgRole{OrgNone, OrgMember, OrgAdmin, OrgOwner}
)

// ---- VaultLog as a branch view ----

func (v *VaultLog) base() *chain { return &v.chain }

func (v *VaultLog) right(account ID, s uint64) right {
	r := right{rank: slices.Index(vaultRoles, v.roleAt(account, s))}
	if p, ok := v.principals[account]; ok {
		r.until, _ = p.untils.at(s)
	}
	return r
}

func (v *VaultLog) holds(account ID, s uint64) bool { return v.roleAt(account, s) != RoleNone }

func (v *VaultLog) adminRank() int { return 3 }

func (v *VaultLog) thresholdAt(uint64) uint64 { return 1 }

// effect applies a vault-log entry of the copy to A's head state: grant (role and until; it ends a setup of its
// principal, BG-2), set-role (keeps the until, TG-2), revoke and end-breakglass.
func (v *VaultLog) effect(e *Entry, fk *LogFork) {
	switch e.Type {
	case TypeGrant:
		var b GrantBody
		_ = cbor.Unmarshal(e.Body, &b) // validated when the client added it
		id, _ := b.Principal.ID()
		fk.rights[id] = right{rank: slices.Index(vaultRoles, b.Role), until: b.Until}
		v.endOnA(fk, id)
	case TypeSetRole:
		var b VaultSetRoleBody
		_ = cbor.Unmarshal(e.Body, &b)
		r := fk.rightOf(v, b.Principal)
		r.rank = slices.Index(vaultRoles, b.Role)
		fk.rights[b.Principal] = r
	case TypeRevoke:
		var b RevokeBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.rights[b.Principal] = right{}
	case TypeEndBreakGlass:
		var b EndBreakGlassBody
		_ = cbor.Unmarshal(e.Body, &b)
		v.endOnA(fk, b.Responder)
	}
}

// endOnA records that A ended the setup of a responder that was active after f − 1 (BG-2). A setup that A itself
// made is not on B and needs nothing.
func (v *VaultLog) endOnA(fk *LogFork, responder ID) {
	if bg := v.setupAt(responder, fk.Seq-1); bg != nil {
		fk.ended[responder] = bg.Seq
	}
}

func (v *VaultLog) restrict(fk *LogFork) { fk.Ended = sortedKeys(fk.ended) }

// keeps reports whether no setup A ended is active in the state after s (FR-8 (iv)).
func (v *VaultLog) keeps(fk *LogFork, s uint64) bool {
	for _, r := range fk.Ended {
		if v.endedActive(fk, r, s) {
			return false
		}
	}
	return true
}

// endedActive reports whether the setup of responder that A ended is active in the state after s. Another setup of
// the responder that B made is a decision of B's admins (a request names no setup; BG-4 binds a first sight to the
// setup in force).
func (v *VaultLog) endedActive(fk *LogFork, responder ID, s uint64) bool {
	bg := v.setupAt(responder, s)
	if bg == nil {
		return false
	}
	return bg.Seq == fk.ended[responder]
}

func (v *VaultLog) signedAsRemoved(*LogFork, *Entry) bool { return false }

// ---- OrgLog as a branch view ----

func (o *OrgLog) base() *chain { return &o.chain }

func (o *OrgLog) right(account ID, s uint64) right {
	return right{rank: slices.Index(orgRoles, o.roleAt(account, s))}
}

func (o *OrgLog) holds(account ID, s uint64) bool { return o.roleAt(account, s) != OrgNone }

func (o *OrgLog) adminRank() int { return 2 }

// effect applies an org-log entry of the copy to A's head state: add-member, remove-member and set-role (roles),
// set-threshold, set-policy, set-group and delete-group.
func (o *OrgLog) effect(e *Entry, fk *LogFork) {
	switch e.Type {
	case TypeAddMember:
		var b AddMemberBody
		_ = cbor.Unmarshal(e.Body, &b) // validated when the client added it
		fk.rights[b.Member.Account] = right{rank: slices.Index(orgRoles, b.Role)}
	case TypeRemoveMember:
		var b RemoveMemberBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.rights[b.Member] = right{}
	case TypeSetRole:
		var b OrgSetRoleBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.rights[b.Member] = right{rank: slices.Index(orgRoles, b.Role)}
	default:
		teamEffect(e, fk)
	}
}

// DroppableAbandoned reports whether the entries of a copy's suffix may be dropped after a switch of account logs
// (FR-9, OI-65, OI-189): each is signed only by one account whose switched log switched returns (the own account
// after FR-5, a pinned account after FR-12) at a signer position where that log holds another entry (a position of
// an abandoned branch, which no longer validates: SR-2, ErrFork) and has a type that reduces nobody's rights (vault
// logs: anchor, rotate, grant; org logs: anchor, add-member). A position beyond the switched log's head is not
// enough: it may be a newer position not synced yet. An empty suffix is not droppable.
func DroppableAbandoned(suffix []*Entry, switched func(ID) (*AccountLog, bool)) bool {
	if len(suffix) == 0 {
		return false
	}
	for _, e := range suffix {
		if !abandonedBy(e, switched) {
			return false
		}
		if !droppableTypes[e.Log.Kind][e.Type] {
			return false
		}
	}
	return true
}

// abandonedBy reports whether e is signed only by one account whose switched log holds another entry at the
// signer position.
func abandonedBy(e *Entry, switched func(ID) (*AccountLog, bool)) bool {
	if len(e.Signers) != 1 {
		return false
	}
	s := e.Signers[0]
	l, ok := switched(s.Account)
	if !ok {
		return false
	}
	return errors.Is(l.Contains(s.Ref), ErrFork)
}

// droppableTypes are the entry types FR-9 may drop, per log kind.
var droppableTypes = map[Kind]map[string]bool{
	KindVault: {TypeAnchor: true, TypeRotate: true, TypeGrant: true},
	KindOrg:   {TypeAnchor: true, TypeAddMember: true},
}
