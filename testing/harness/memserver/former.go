package memserver

import "github.com/WayneNani/symbolon/core/logs"

// Former co-members (spec/05 SH-2a, OI-59), as server/ enforces them (migration 00011): when two accounts stop
// sharing any vault (mirror membership, any role) and any org (both admitted), each may keep reading the other's
// account log, but only the prefix that existed at that moment. Vault history (SH-2b, OI-80, migration 00012): when
// an account's membership of a vault ends while other members remain, every current member of that vault reads the
// account's log up to its length at that moment. The readable prefix is the larger of the two. Sharing again restores
// the normal rules; a deleted account is governed by AD-5 alone.

// noLimit is the read limit of a log that is readable in full.
const noLimit = ^uint64(0)

// shares reports whether two accounts share a vault or are both admitted members of an org; the caller holds the
// lock.
func (s *Server) shares(a, b logs.ID) bool {
	for _, v := range s.vaults {
		_, inA := v.roles[a]
		_, inB := v.roles[b]
		if inA && inB {
			return true
		}
	}
	for _, o := range s.orgs {
		ra, inA := o.roles[a]
		rb, inB := o.roles[b]
		if inA && inB && admitted(ra) && admitted(rb) {
			return true
		}
	}
	return false
}

// left records that account's membership of a vault or org ended while peers stayed (the other members; in an org
// the admitted ones): every peer with which it now shares nothing keeps reading its account log up to the current
// length, and it keeps reading the peer's (SH-2a); a cut-off only grows. The caller holds the lock.
func (s *Server) left(account logs.ID, peers map[logs.ID]string, org bool) {
	for p, role := range peers {
		if p == account || (org && !admitted(role)) || s.shares(account, p) {
			continue
		}
		s.cut(p, account)
		s.cut(account, p)
	}
}

// leftVault records that account's membership of a vault ended (it is no longer in vd.roles): the remaining members
// read its account log up to the current length (SH-2b; a cut-off only grows), and the pairs that now share nothing
// keep their prefixes (SH-2a). The caller holds the lock.
func (s *Server) leftVault(vd *vault, account logs.ID) {
	if len(vd.roles) > 0 {
		if vd.former == nil {
			vd.former = map[logs.ID]uint64{}
		}
		vd.former[account] = max(vd.former[account], s.logLen(account))
	}
	s.left(account, vd.roles, false)
}

// logLen returns the number of entries of an account log.
func (s *Server) logLen(account logs.ID) uint64 {
	return uint64(len(s.logs[logs.LogID{Kind: logs.KindAccount, ID: account}]))
}

// cut sets the prefix of account's log that reader keeps reading to the log's current length.
func (s *Server) cut(reader, account logs.ID) {
	if s.former[reader] == nil {
		s.former[reader] = map[logs.ID]uint64{}
	}
	s.former[reader][account] = max(s.former[reader][account], s.logLen(account))
}

// forget drops every cut-off a deleted account is part of, pairwise and per vault (AD-5 alone decides then), and its
// positions in the mirrors of the vaults (05 RV-9); the caller holds the lock.
func (s *Server) forget(account logs.ID) {
	delete(s.former, account)
	for _, m := range s.former {
		delete(m, account)
	}
	for _, v := range s.vaults {
		delete(v.former, account)
		delete(v.positions, account)
	}
}

// formerLimit returns the prefix of another account's log that the caller reads as a former co-member (SH-2a) or as a
// member of a vault the account has left (SH-2b): the largest applicable cut-off.
func (c *Session) formerLimit(other logs.ID) (uint64, bool) {
	n, ok := c.s.former[c.account][other]
	for _, v := range c.s.vaults {
		if _, member := v.roles[c.account]; !member {
			continue
		}
		if m, left := v.former[other]; left {
			n, ok = max(n, m), true
		}
	}
	return n, ok
}
