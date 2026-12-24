package logs

import (
	"maps"
	"slices"
)

// Clone returns an independent copy of a log: entries appended to one do not change the other. What never changes
// after it was validated is shared (entries, bundles, bodies, groups, policies), as is the resolver. Clone checks
// nothing: unlike a replay it resolves no signer again and evaluates no obligation again (AN-1).
func (l *AccountLog) Clone() *AccountLog {
	c := *l
	c.chain = l.copyChain()
	c.epochs = slices.Clone(l.epochs)
	c.auth = clonePtrs(l.auth)
	c.order = slices.Clone(l.order)
	c.activeKid = maps.Clone(l.activeKid)
	c.everKids = maps.Clone(l.everKids)
	c.creds = clonePtrs(l.creds)
	return &c
}

// Clone returns an independent copy (see AccountLog.Clone).
func (v *VaultLog) Clone() *VaultLog {
	c := *v
	c.chain = v.copyChain()
	c.signers.lastRef = maps.Clone(v.signers.lastRef)
	c.anchors.open = slices.Clone(v.anchors.open)
	c.tkCommits = slices.Clone(v.tkCommits)
	c.epochs = slices.Clone(v.epochs)
	c.pendingRot = slices.Clone(v.pendingRot)
	c.principals = clonePtrs(v.principals)
	for _, p := range c.principals {
		p.roles = slices.Clone(p.roles)
		p.untils = slices.Clone(p.untils)
	}
	c.senders = slices.Clone(v.senders)
	c.requests = maps.Clone(v.requests)
	c.barriers = slices.Clone(v.barriers)
	c.setups = slices.Clone(v.setups)
	for i, s := range c.setups {
		b := *s
		c.setups[i] = &b
	}
	return &c
}

// Clone returns an independent copy (see AccountLog.Clone).
func (o *OrgLog) Clone() *OrgLog {
	c := *o
	c.chain = o.copyChain()
	c.signers.lastRef = maps.Clone(o.signers.lastRef)
	c.anchors.open = slices.Clone(o.anchors.open)
	c.members = clonePtrs(o.members)
	for _, m := range c.members {
		m.roles = slices.Clone(m.roles)
	}
	c.groups = clonePtrs(o.groups)
	for _, h := range c.groups {
		*h = slices.Clone(*h)
	}
	c.proposals = maps.Clone(o.proposals)
	c.thresholds = slices.Clone(o.thresholds)
	c.policies = slices.Clone(o.policies)
	return &c
}

func (c *chain) copyChain() chain {
	return chain{id: c.id, entries: slices.Clone(c.entries), hashes: slices.Clone(c.hashes), byHash: maps.Clone(c.byHash)}
}

// clonePtrs copies a map and the value behind each of its pointers.
func clonePtrs[K comparable, V any](m map[K]*V) map[K]*V {
	out := make(map[K]*V, len(m))
	for k, p := range m {
		v := *p
		out[k] = &v
	}
	return out
}
