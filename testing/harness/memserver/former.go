package memserver

import "github.com/WayneNani/symbolon/core/logs"

// Former co-members (spec/05 SH-2a, OI-59), as server/ enforces them (migration 00012): when two accounts stop
// sharing any vault (mirror membership, any role) and any org (both admitted), each may keep reading the other's
// account log, but only the prefix that existed at that moment. Sharing again restores the normal rules; a deleted
// account is governed by AD-5 alone.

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

// cut sets the prefix of account's log that reader keeps reading to the log's current length.
func (s *Server) cut(reader, account logs.ID) {
	if s.former[reader] == nil {
		s.former[reader] = map[logs.ID]uint64{}
	}
	n := uint64(len(s.logs[logs.LogID{Kind: logs.KindAccount, ID: account}]))
	s.former[reader][account] = max(s.former[reader][account], n)
}

// forget drops every cut-off a deleted account is part of (AD-5 alone decides then); the caller holds the lock.
func (s *Server) forget(account logs.ID) {
	delete(s.former, account)
	for _, m := range s.former {
		delete(m, account)
	}
}

// formerLimit returns the prefix of another account's log that the caller reads as a former co-member.
func (c *Session) formerLimit(other logs.ID) (uint64, bool) {
	n, ok := c.s.former[c.account][other]
	return n, ok
}
