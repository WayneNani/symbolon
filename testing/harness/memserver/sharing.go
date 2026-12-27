package memserver

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Sharing limits of server/.
const (
	MaxOpenInvites = 32
	InviteTTL      = 7 * 24 * 3600
)

// Org roles (server-side mirror): "invited" is an account that redeemed an invitation
// and was not admitted yet (SH-2, OI-44); "manager" is a member that manages a group (OL-3, OI-43).
const (
	OrgOwner   = "owner"
	OrgAdmin   = "admin"
	OrgManager = "manager"
	OrgMember  = "member"
	OrgInvited = "invited"
)

func orgAdmin(role string) bool { return role == OrgOwner || role == OrgAdmin }

// orgWriter reports whether a role may append to the org log: owners, admins and group managers.
func orgWriter(role string) bool { return orgAdmin(role) || role == OrgManager }

// admitted reports whether a role is a member admitted in the org log (not merely invited).
func admitted(role string) bool { return role != OrgInvited }

// orgRoles are the roles SetOrgMember may set.
var orgRoles = map[string]bool{OrgOwner: true, OrgAdmin: true, OrgManager: true, OrgMember: true, OrgInvited: true}

// mayRead applies the read rules of server/ to a log and returns the number of leading entries the caller may
// read: the own account log; another account's log for co-members and authors, and its prefix for former
// co-members (SH-2a) and for the members of a vault it has left (SH-2b); vault logs for members; org logs for org
// members (an invited account reads only the genesis, GetLog).
func (c *Session) mayRead(id logs.LogID) (uint64, error) {
	switch id.Kind {
	case logs.KindVault:
		return noLimit, c.member(id.ID, false)
	case logs.KindOrg:
		o, ok := c.s.orgs[id.ID]
		if !ok {
			return 0, sync.ErrForbidden
		}
		if _, member := o.roles[c.account]; !member {
			return 0, sync.ErrForbidden
		}
		return noLimit, nil // org-log reads are not gated (spec/24 IP-14)
	default:
		if id.ID == c.account || c.linked(id.ID) || c.emergencyLinked(id.ID) {
			return noLimit, nil
		}
		if owner, ok := c.s.owners[c.account]; ok && owner == id.ID {
			return noLimit, nil // a machine session reads its owner's account log (MA-6)
		}
		if n, ok := c.formerLimit(id.ID); ok {
			return n, nil
		}
		return 0, sync.ErrNotFound
	}
}

// RegisterMachine records a machine of an owner account: a session of the machine id may read the owner's account
// log (server/: RegisterMachine and the machine policies).
func (s *Server) RegisterMachine(machine, owner logs.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners[machine] = owner
}

// invitedIn reports whether the caller is only invited to the org of a log (it then reads only the genesis).
func (c *Session) invitedIn(id logs.LogID) bool {
	if id.Kind != logs.KindOrg {
		return false
	}
	return c.s.orgs[id.ID].roles[c.account] == OrgInvited
}

// linked reports whether the caller may read another account's log: co-member of a vault or both admitted to an
// org, an owner or admin of an org to which the other account is invited, or the account authored log entries or
// heads in one of the caller's vaults or orgs (only the genesis of an org the caller is invited to).
func (c *Session) linked(other logs.ID) bool {
	if c.sharesOrg(other) {
		return true
	}
	if c.tombstoned(other) {
		return true
	}
	for _, o := range c.s.orgs {
		if orgAdmin(o.roles[c.account]) && o.roles[other] == OrgInvited {
			return true
		}
	}
	for vid, v := range c.s.vaults {
		if _, member := v.roles[c.account]; !member {
			continue
		}
		if _, ok := v.roles[other]; ok {
			return true
		}
		if authored(c.s.logs[logs.LogID{Kind: logs.KindVault, ID: vid}], other) || authored(v.heads, other) {
			return true
		}
	}
	for oid, o := range c.s.orgs {
		role, member := o.roles[c.account]
		if !member {
			continue
		}
		list := c.s.logs[logs.LogID{Kind: logs.KindOrg, ID: oid}]
		if !admitted(role) {
			list = list[:min(len(list), 1)]
		}
		if authored(list, other) {
			return true
		}
	}
	return false
}

func authored(list []record, account logs.ID) bool {
	return slices.ContainsFunc(list, func(r record) bool { return r.author == account })
}

// sharesOrg reports whether the caller and other are both admitted members of some org (SH-2).
func (c *Session) sharesOrg(other logs.ID) bool {
	for _, o := range c.s.orgs {
		a, inA := o.roles[c.account]
		b, inB := o.roles[other]
		if inA && inB && admitted(a) && admitted(b) {
			return true
		}
	}
	return false
}

// sharesOpenOrg is sharesOrg with the IdP gate on the caller's side (24 IP-14, server/: app.shares_open_org): an org
// whose gate refuses the caller does not count.
func (c *Session) sharesOpenOrg(other logs.ID) bool {
	for id, o := range c.s.orgs {
		a, inA := o.roles[c.account]
		b, inB := o.roles[other]
		if inA && inB && admitted(a) && admitted(b) && c.idpOpen(id) {
			return true
		}
	}
	return false
}

func sortedMemberships[T any](m map[logs.ID]T, role func(T) (string, bool)) []sync.Membership {
	var out []sync.Membership
	for id, v := range m {
		if r, ok := role(v); ok {
			out = append(out, sync.Membership{ID: id, Role: r})
		}
	}
	slices.SortFunc(out, func(a, b sync.Membership) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out
}

// ListVaults implements sync.Transport.
func (c *Session) ListVaults(context.Context) ([]sync.Membership, error) {
	defer c.lock()()
	return sortedMemberships(c.s.vaults, func(v *vault) (string, bool) {
		r, ok := v.roles[c.account]
		return r, ok
	}), nil
}

// ListOrgs implements sync.Transport.
func (c *Session) ListOrgs(context.Context) ([]sync.Membership, error) {
	defer c.lock()()
	return sortedMemberships(c.s.orgs, func(o *org) (string, bool) {
		r, ok := o.roles[c.account]
		return r, ok
	}), nil
}

// admin returns a vault the caller administers.
func (c *Session) admin(v logs.ID) (*vault, error) {
	vd, ok := c.s.vaults[v]
	if !ok {
		return nil, sync.ErrForbidden
	}
	if vd.roles[c.account] != RoleAdmin {
		return nil, sync.ErrForbidden
	}
	return vd, nil
}

// ListVaultMembers implements sync.Transport: vault admins only.
func (c *Session) ListVaultMembers(_ context.Context, v logs.ID) ([]sync.Membership, error) {
	defer c.lock()()
	vd, err := c.admin(v)
	if err != nil {
		return nil, err
	}
	return sortedMemberships(vd.roles, func(r string) (string, bool) { return r, true }), nil
}

// SetVaultMember implements sync.Transport: vault admins only; a new member must share an org with the caller
// whose gate admits the caller (24 IP-14); an admin remains. The position that the role comes from lies in the stored log
// and not before the one of the account's last accepted change (05 RV-9); server/ also takes calls without one from
// clients of before, which this interface cannot express.
func (c *Session) SetVaultMember(_ context.Context, v, account logs.ID, role string, logSeq uint64) error {
	defer c.lock()()
	vd, err := c.admin(v)
	if err != nil {
		return err
	}
	if logSeq >= uint64(len(c.s.logs[logs.LogID{Kind: logs.KindVault, ID: v}])) || logSeq < vd.positions[account] {
		return sync.ErrConflict
	}
	old, exists := vd.roles[account]
	switch {
	case role == "":
		delete(vd.roles, account)
	case exists || c.sharesOpenOrg(account):
		vd.roles[account] = role
		c.s.remember(account, v)
	default:
		return sync.ErrForbidden
	}
	for _, r := range vd.roles {
		if r == RoleAdmin {
			if exists && role == "" {
				c.s.leftVault(vd, account) // the membership ended (SH-2a, SH-2b)
			}
			if vd.positions == nil {
				vd.positions = map[logs.ID]uint64{}
			}
			if !c.s.deleted[account] {
				vd.positions[account] = logSeq
			}
			c.s.write()
			return nil
		}
	}
	if exists {
		vd.roles[account] = old
	}
	return sync.ErrInvalid
}

func (c *Session) putShareEnvelope(v, to logs.ID, machine bool, logSeq uint64, payload []byte) (uint64, error) {
	if len(payload) > MaxEnvelope {
		return 0, sync.ErrTooLarge
	}
	if len(payload) == 0 {
		return 0, sync.ErrInvalid
	}
	vd, err := c.admin(v)
	if err != nil {
		return 0, err
	}
	if _, member := vd.roles[to]; !member {
		return 0, sync.ErrForbidden
	}
	c.s.cursor++
	seq := logSeq
	vd.envelopes = append(vd.envelopes, shareEnvelope{w: c.s.write(), recipient: to, machine: machine,
		e: sync.Envelope{ID: logs.NewID(), Recipient: to[:], LogSeq: &seq, Payload: bytes.Clone(payload), Cursor: c.s.cursor}})
	return c.s.cursor, nil
}

// PutVaultEnvelope implements sync.Transport.
func (c *Session) PutVaultEnvelope(_ context.Context, v, account logs.ID, logSeq uint64, payload []byte) (uint64, error) {
	defer c.lock()()
	return c.putShareEnvelope(v, account, false, logSeq, payload)
}

// PutMachineEnvelope implements sync.Transport.
func (c *Session) PutMachineEnvelope(_ context.Context, v, m logs.ID, logSeq uint64, payload []byte) (uint64, error) {
	defer c.lock()()
	return c.putShareEnvelope(v, m, true, logSeq, payload)
}

// GetVaultEnvelopes implements sync.Transport: the envelopes of the caller, an account or a machine, in a vault it is a
// member of.
func (c *Session) GetVaultEnvelopes(_ context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	defer c.lock()()
	vd, ok := c.s.vaults[v]
	if !ok {
		return nil, sync.ErrForbidden
	}
	if _, member := vd.roles[c.account]; !member {
		return nil, sync.ErrForbidden
	}
	var out []sync.Envelope
	for _, x := range vd.envelopes {
		if x.recipient == c.account && x.e.Cursor > after && c.visible(x.w) {
			out = append(out, clone(x.e))
			kind := "vault-envelope"
			if x.machine {
				kind = "machine-envelope"
			}
			c.record(v, kind, x.e.ID, 0)
		}
	}
	return out, nil
}

// MachineEnvelopes returns the envelopes stored for a machine in a vault (the machine reads them through its own
// session on server/; the harness hands them over).
func (s *Server) MachineEnvelopes(v, m logs.ID) []sync.Envelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sync.Envelope
	if vd, ok := s.vaults[v]; ok {
		for _, x := range vd.envelopes {
			if x.machine && x.recipient == m {
				out = append(out, clone(x.e))
			}
		}
	}
	return out
}

// CreateOrg implements sync.Transport.
func (c *Session) CreateOrg(_ context.Context, id logs.ID) error {
	defer c.lock()()
	if _, ok := c.s.orgs[id]; ok {
		return sync.ErrConflict
	}
	c.s.orgs[id] = &org{roles: map[logs.ID]string{c.account: OrgOwner}}
	c.s.remember(c.account, id)
	c.s.write()
	return nil
}

// orgAsAdmin returns an org the caller owns or administers; a non-member gets ErrForbidden.
func (c *Session) orgAsAdmin(id logs.ID) (*org, error) {
	o, ok := c.s.orgs[id]
	if !ok {
		return nil, sync.ErrForbidden
	}
	if !orgAdmin(o.roles[c.account]) {
		return nil, sync.ErrForbidden
	}
	return o, c.idpOrg(id)
}

// SetOrgMember implements sync.Transport: org admins change roles of current members; an owner remains.
func (c *Session) SetOrgMember(_ context.Context, id, account logs.ID, role string) error {
	defer c.lock()()
	o, err := c.orgAsAdmin(id)
	if err != nil {
		return err
	}
	if role != "" && !orgRoles[role] {
		return sync.ErrInvalid
	}
	old, member := o.roles[account]
	if !member {
		return sync.ErrNotFound
	}
	if role == "" {
		delete(o.roles, account)
		c.s.idp.dropMember(id, account)
	} else {
		o.roles[account] = role
	}
	for _, r := range o.roles {
		if r == OrgOwner {
			if admitted(old) && (role == "" || role == OrgInvited) {
				c.s.left(account, o.roles, true) // the admitted membership ended (SH-2a)
			}
			c.s.write()
			return nil
		}
	}
	o.roles[account] = old
	return sync.ErrInvalid
}

// CreateOrgInvite implements sync.Transport: at most 32 open invitations per org, valid 7 days.
func (c *Session) CreateOrgInvite(_ context.Context, id, inv logs.ID, tokenHash logs.Hash) error {
	defer c.lock()()
	o, err := c.orgAsAdmin(id)
	if err != nil {
		return err
	}
	now, open := c.s.now(), 0
	for _, x := range o.invites {
		if x.id == inv {
			return sync.ErrConflict
		}
		if x.redeemed == (logs.ID{}) && x.expires > now {
			open++
		}
	}
	if open >= MaxOpenInvites {
		return sync.ErrRateLimited
	}
	o.invites = append(o.invites, invite{id: inv, hash: tokenHash, expires: now + InviteTTL})
	c.s.write()
	return nil
}

// RedeemOrgInvite implements sync.Transport.
func (c *Session) RedeemOrgInvite(_ context.Context, id logs.ID, secret []byte) error {
	defer c.lock()()
	o, ok := c.s.orgs[id]
	if !ok {
		return sync.ErrNotFound
	}
	h, now := sync.InviteHash(secret), c.s.now()
	for i := range o.invites {
		x := &o.invites[i]
		if x.hash != h || x.redeemed != (logs.ID{}) || x.expires <= now {
			continue
		}
		x.redeemed, x.at = c.account, now
		if _, member := o.roles[c.account]; !member {
			o.roles[c.account] = OrgInvited
			c.s.remember(c.account, id)
		}
		c.s.write()
		return nil
	}
	return sync.ErrNotFound
}

// ListOrgInvites implements sync.Transport, for org admins: open invitations, and those redeemed in the last 7 days by an
// account that waits for its admission; other members see none, non-members are refused.
func (c *Session) ListOrgInvites(_ context.Context, id logs.ID) ([]sync.OrgInvite, error) {
	defer c.lock()()
	o, ok := c.s.orgs[id]
	if !ok {
		return nil, sync.ErrForbidden
	}
	role, member := o.roles[c.account]
	if !member {
		return nil, sync.ErrForbidden
	}
	if !orgAdmin(role) {
		return nil, nil
	}
	now := c.s.now()
	var out []sync.OrgInvite
	for _, x := range o.invites {
		open := x.redeemed == (logs.ID{}) && x.expires > now
		recent := x.redeemed != (logs.ID{}) && x.at+InviteTTL > now && o.roles[x.redeemed] == OrgInvited
		if open || recent {
			out = append(out, sync.OrgInvite{ID: x.id, RedeemedBy: x.redeemed})
		}
	}
	return out, nil
}
