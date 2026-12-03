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
// rights A reduced and the accounts that hold rights on A's head but none on B's.
type LogFork struct {
	Seq       uint64
	Own       []*Entry
	Served    *Entry
	Reduced   []ID
	OnlyOwn   []ID
	roles     map[ID]int // A's role ranks at its head, for the accounts A's entries from Seq on changed
	threshold uint64     // A's quorum threshold at its head (1 for vault logs)
}

// branchView is what FR-8 needs of a replayed served branch B (VaultLog, OrgLog).
type branchView interface {
	base() *chain
	rank(account ID, s uint64) int            // role rank in the state after s (0: no role)
	holds(account ID, s uint64) bool          // whether the account has a role in the state after s
	adminRank() int                           // the lowest rank that may resolve
	thresholdAt(s uint64) uint64              // quorum threshold in the state after s (1 for vault logs)
	effect(e *Entry, roles map[ID]int) uint64 // applies a copy entry to A's roles; returns a new threshold or 0
}

// Fork compares the client's copy of this vault log with it (the replayed served branch B, FR-6). It returns the
// fork, or false if B holds the whole copy; an error if the fork lies before the copy (Divergence) or at genesis.
func (v *VaultLog) Fork(copied []*Entry) (*LogFork, bool, error) { return forkOf(v, copied) }

// Fork compares the client's copy of this org log with it (FR-6); see VaultLog.Fork.
func (o *OrgLog) Fork(copied []*Entry) (*LogFork, bool, error) { return forkOf(o, copied) }

// forkOf finds the fork of a copy against B and A's roles at its head from the copy's entries (FR-8: they were
// validated when the client added them and are not replayed again).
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
	fk := &LogFork{Seq: f, Own: own, roles: map[ID]int{}, threshold: b.thresholdAt(f - 1)}
	if e, ok := c.Entry(f); ok {
		fk.Served = e
	}
	for _, e := range own {
		if t := b.effect(e, fk.roles); t > 0 {
			fk.threshold = t
		}
	}
	for _, id := range sortedKeys(fk.roles) {
		if fk.roles[id] < b.rank(id, f-1) {
			fk.Reduced = append(fk.Reduced, id)
		}
	}
	fk.OnlyOwn = onlyOwn(b, fk)
	return fk, true, nil
}

// onlyOwn returns the accounts that A's entries from the fork on gave a role at A's head or that signed one of
// them, and that hold no role at B's head.
func onlyOwn(b branchView, fk *LogFork) []ID {
	var ids []ID
	for id, r := range fk.roles {
		if r == 0 { // ranks are ≥ 0 (validated roles)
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

func sortedKeys(m map[ID]int) []ID {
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
	if b.rank(account, fk.Seq-1) < b.adminRank() {
		return fail("FR-8", fk.Seq, ErrFork)
	}
	if b.rank(account, b.base().Head().Seq) < b.adminRank() {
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
//   - (iii) no entry of B from f on is signed by an account whose rights A reduced;
//   - (iv) no such account has a higher role on B than at A's head, in the state after the first rotate after the
//     resolve-fork and after every later entry (at B's head without such a rotate; org logs have none).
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
	}
	for _, e := range c.entries[c.firstRotateAfter(rf):] {
		for _, id := range fk.Reduced {
			if b.rank(id, e.Seq) > fk.roles[id] {
				return Resolution{}, fail("FR-8", e.Seq, ErrFork)
			}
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
		if b.rank(s.Account, fk.Seq-1) < b.adminRank() {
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

// Carry returns the accounts whose rights A reduced and that hold a higher role at the head of B, with the role
// A's head gives them, for the carry-over a resolver appends after its resolve-fork (FR-7). Vault roles are Role
// values, org roles OrgRole values; the result is sorted by account.
func (v *VaultLog) Carry(fk *LogFork) []Carried {
	out := carried(v, fk)
	for i := range out {
		out[i].Role = string(vaultRoles[out[i].rank])
	}
	return out
}

// Carry returns the carry-over of an org-log fork (see VaultLog.Carry).
func (o *OrgLog) Carry(fk *LogFork) []Carried {
	out := carried(o, fk)
	for i := range out {
		out[i].Role = string(orgRoles[out[i].rank])
	}
	return out
}

// Carried is one reduction of the abandoned branch that a resolution carries over (FR-7): the account and the role
// it holds at A's head ("" for none).
type Carried struct {
	Account ID
	Role    string
	rank    int
}

func carried(b branchView, fk *LogFork) []Carried {
	head := b.base().Head().Seq
	var out []Carried
	for _, id := range fk.Reduced {
		if b.rank(id, head) > fk.roles[id] {
			out = append(out, Carried{Account: id, rank: fk.roles[id]})
		}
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

func (v *VaultLog) rank(account ID, s uint64) int {
	return slices.Index(vaultRoles, v.roleAt(account, s))
}

func (v *VaultLog) holds(account ID, s uint64) bool { return v.roleAt(account, s) != RoleNone }

func (v *VaultLog) adminRank() int { return 3 }

func (v *VaultLog) thresholdAt(uint64) uint64 { return 1 }

// effect applies a vault-log entry of the copy to A's roles: grant, set-role and revoke.
func (v *VaultLog) effect(e *Entry, roles map[ID]int) uint64 {
	switch e.Type {
	case TypeGrant:
		var b GrantBody
		_ = cbor.Unmarshal(e.Body, &b) // validated when the client added it
		id, _ := b.Principal.ID()
		roles[id] = slices.Index(vaultRoles, b.Role)
	case TypeSetRole:
		var b VaultSetRoleBody
		_ = cbor.Unmarshal(e.Body, &b)
		roles[b.Principal] = slices.Index(vaultRoles, b.Role)
	case TypeRevoke:
		var b RevokeBody
		_ = cbor.Unmarshal(e.Body, &b)
		roles[b.Principal] = 0
	}
	return 0
}

// ---- OrgLog as a branch view ----

func (o *OrgLog) base() *chain { return &o.chain }

func (o *OrgLog) rank(account ID, s uint64) int { return slices.Index(orgRoles, o.roleAt(account, s)) }

func (o *OrgLog) holds(account ID, s uint64) bool { return o.roleAt(account, s) != OrgNone }

func (o *OrgLog) adminRank() int { return 2 }

// effect applies an org-log entry of the copy to A's roles and threshold: add-member, remove-member, set-role and
// set-threshold.
func (o *OrgLog) effect(e *Entry, roles map[ID]int) uint64 {
	switch e.Type {
	case TypeAddMember:
		var b AddMemberBody
		_ = cbor.Unmarshal(e.Body, &b) // validated when the client added it
		roles[b.Member.Account] = slices.Index(orgRoles, b.Role)
	case TypeRemoveMember:
		var b RemoveMemberBody
		_ = cbor.Unmarshal(e.Body, &b)
		roles[b.Member] = 0
	case TypeSetRole:
		var b OrgSetRoleBody
		_ = cbor.Unmarshal(e.Body, &b)
		roles[b.Member] = slices.Index(orgRoles, b.Role)
	case TypeSetThreshold:
		var b SetThresholdBody
		_ = cbor.Unmarshal(e.Body, &b)
		return b.Threshold
	}
	return 0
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
