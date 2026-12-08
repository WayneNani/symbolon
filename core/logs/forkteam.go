package logs

import (
	"bytes"
	"maps"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
)

// The restrictions of an abandoned org-log branch that are not roles (03 FR-7, FR-8): a raised quorum threshold
// (13 QR-1), tightened policy keys (13 PO-2) and members or managers removed from a group (OL-3). A resolution
// carries them over like a role reduction, so that a server cannot undo them by forking the log.

// teamEffect applies the team entries of the copy to A's head state: set-threshold, set-policy, set-group and
// delete-group.
func teamEffect(e *Entry, fk *LogFork) {
	switch e.Type {
	case TypeSetThreshold:
		var b SetThresholdBody
		_ = cbor.Unmarshal(e.Body, &b) // validated when the client added it
		fk.threshold = b.Threshold
	case TypeSetPolicy:
		var b SetPolicyBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.policy = &b
	case TypeSetGroup:
		var b SetGroupBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.groups[b.Group] = &Group{ID: b.Group, Members: b.Members, Managers: b.Managers}
	case TypeDeleteGroup:
		var b DeleteGroupBody
		_ = cbor.Unmarshal(e.Body, &b)
		fk.groups[b.Group] = nil
	}
}

// restrict records A's restrictions that are not roles against the state after f − 1: a higher threshold, the
// policy keys in which A's policy is stricter or not comparable, and per group the members and managers A removed.
func (o *OrgLog) restrict(fk *LogFork) {
	f := fk.Seq - 1
	if fk.threshold > o.thresholdAt(f) {
		fk.Threshold = fk.threshold
		for _, e := range o.entries[fk.Seq:] {
			if e.Proposal != nil && uint64(len(e.Signers)) < fk.Threshold { // QU-2: every signer is owner or admin
				fk.Underquorum = append(fk.Underquorum, e)
			}
		}
	}
	if fk.policy != nil {
		before := o.policyBodyAt(f)
		for _, k := range policyKeysOf(&before, fk.policy) {
			if !policyAtLeast(k, &before, fk.policy) {
				fk.Policy = append(fk.Policy, k)
			}
		}
	}
	for _, id := range sortedKeys(fk.groups) {
		g, ok := o.groupAt(id, f)
		if !ok {
			continue // a group A created: B has nothing of it
		}
		var now Group // a group A deleted has neither members nor managers
		if a := fk.groups[id]; a != nil {
			now = *a
		}
		r := GroupReduction{Group: id, Members: missing(g.Members, now.Members),
			Managers: missing(g.Managers, now.Managers)}
		if len(r.Members)+len(r.Managers) > 0 {
			fk.Groups = append(fk.Groups, r)
		}
	}
}

// missing returns the ids of ids that are not in kept, in the order of ids.
func missing(ids, kept []ID) []ID {
	var out []ID
	for _, id := range ids {
		if !slices.Contains(kept, id) {
			out = append(out, id)
		}
	}
	return out
}

// keeps reports whether the state after s keeps A's restrictions that are not roles (FR-8 (iv)): a threshold at
// least A's raised one, every key A tightened at least as strict as on A, and no removed member or manager back in
// its group (a group B deleted keeps them all).
func (o *OrgLog) keeps(fk *LogFork, s uint64) bool {
	if o.thresholdAt(s) < fk.Threshold {
		return false
	}
	if len(o.laxKeys(fk, s)) > 0 {
		return false
	}
	for _, r := range fk.Groups {
		if o.readmits(r, s) {
			return false
		}
	}
	return true
}

// laxKeys returns the keys A tightened in which the policy after s is less strict than A's head policy.
func (o *OrgLog) laxKeys(fk *LogFork, s uint64) []string {
	now := o.policyBodyAt(s)
	var out []string
	for _, k := range fk.Policy {
		if !policyAtLeast(k, &now, fk.policy) {
			out = append(out, k)
		}
	}
	return out
}

// readmits reports whether the group of r lists, after s, a member or manager that A removed from it.
func (o *OrgLog) readmits(r GroupReduction, s uint64) bool {
	g, ok := o.groupAt(r.Group, s)
	if !ok {
		return false
	}
	return overlaps(r.Members, g.Members) || overlaps(r.Managers, g.Managers)
}

// overlaps reports whether an id of a is in b.
func overlaps(a, b []ID) bool {
	return slices.ContainsFunc(a, func(id ID) bool { return slices.Contains(b, id) })
}

// signedAsRemoved reports whether e is a set-group of a group from which A removed a manager, signed by that
// account as manager (it is no owner or admin after seq − 1): FR-8 (iii) for the right of a manager (OL-3).
func (o *OrgLog) signedAsRemoved(fk *LogFork, e *Entry) bool {
	if e.Type != TypeSetGroup {
		return false
	}
	var b SetGroupBody
	_ = cbor.Unmarshal(e.Body, &b) // validated by replay
	for _, r := range fk.Groups {
		if r.Group != b.Group {
			continue
		}
		for _, s := range e.Signers {
			if slices.Contains(r.Managers, s.Account) && !o.isAdmin(s.Account, e.Seq-1) {
				return true
			}
		}
	}
	return false
}

// carryTeam adds to out what B's head lacks of A's restrictions that are not roles: a set-group per group that
// still lists a member or manager A removed (without them and without the accounts the role carry-over removes
// before it), a set-threshold and a set-policy (B's policy with the lax keys taken from A's body).
func (o *OrgLog) carryTeam(fk *LogFork, removed []ID, out *CarryOver) {
	head := o.Head().Seq
	for _, r := range fk.Groups {
		if !o.readmits(r, head) {
			continue
		}
		g, _ := o.groupAt(r.Group, head) // readmits found it
		drop := slices.Concat(r.Members, r.Managers, removed)
		out.Groups = append(out.Groups, SetGroupBody{Group: r.Group,
			Members: append([]ID{}, missing(g.Members, drop)...), Managers: append([]ID{}, missing(g.Managers, drop)...)})
	}
	if o.Threshold() < fk.Threshold {
		out.Threshold = fk.Threshold
	}
	if lax := o.laxKeys(fk, head); len(lax) > 0 {
		b := mergePolicy(o.policyBodyAt(head), fk.policy, lax)
		out.Policy = &b
	}
}

// mergePolicy returns the policy body base with the keys taken from from: their values (absent in from: absent,
// the default) and whether they are optional.
func mergePolicy(base SetPolicyBody, from *SetPolicyBody, keys []string) SetPolicyBody {
	out := SetPolicyBody{Policy: maps.Clone(base.Policy), Optional: slices.Clone(base.Optional)}
	for _, k := range keys {
		delete(out.Policy, k)
		if v, ok := from.Policy[k]; ok {
			out.Policy[k] = v
		}
		out.Optional = slices.DeleteFunc(out.Optional, func(x string) bool { return x == k })
		if slices.Contains(from.Optional, k) {
			out.Optional = append(out.Optional, k)
		}
	}
	slices.Sort(out.Optional)
	return out
}

// policyBodyAt returns the body of the last set-policy at or before s, or the empty body of the default policy
// (PO-1).
func (o *OrgLog) policyBodyAt(s uint64) SetPolicyBody {
	for i := s; i > 0; i-- {
		e := o.entries[i]
		if e.Type != TypeSetPolicy {
			continue
		}
		var b SetPolicyBody
		_ = cbor.Unmarshal(e.Body, &b) // validated by replay
		return b
	}
	return SetPolicyBody{Policy: map[string]RawCBOR{}, Optional: []string{}}
}

// policyKeyList holds the keys of v1 (13 PO-2), sorted.
var policyKeyList = []string{PolicyAdminAccess, PolicyBreachCheck, PolicyDeviceStorage, PolicyExport, PolicyIcons,
	PolicyIdP, PolicyMinClient, PolicyShareLinkMaxDays, PolicyShareLinkMaxViews, PolicyShareLinks, PolicySSHConfirm}

// policyKeysOf returns the keys to compare between two policy bodies: the keys of v1 and the keys of either body
// that this client does not know, sorted.
func policyKeysOf(a, b *SetPolicyBody) []string {
	out := slices.Clone(policyKeyList)
	for _, body := range []*SetPolicyBody{a, b} {
		for k := range body.Policy {
			if _, known := policyKeys[k]; !known {
				out = append(out, k)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// policyAtLeast reports whether the policy of body q is at least as strict as the one of body p in key k (13
// PO-2): share links allow < password < forbid; lower caps; a higher min_client; hardware storage; ssh_confirm on;
// breach_check, export and admin_access off; icons forbidden; an idp requirement (the same issuer, client id and
// group, or p without a group, and a max_age no longer). A key this client does not know is compared by its value
// and whether it is optional: any change counts as a restriction (PO-4: it cannot judge it).
func policyAtLeast(k string, q, p *SetPolicyBody) bool {
	if _, known := policyKeys[k]; !known {
		return bytes.Equal(q.Policy[k], p.Policy[k]) && slices.Contains(q.Optional, k) == slices.Contains(p.Optional, k)
	}
	a, _ := decodePolicy(0, q) // validated by replay or when the client added it
	b, _ := decodePolicy(0, p)
	return policyOrder[k](a, b)
}

// policyOrder holds, per key of v1, whether a is at least as strict as b.
var policyOrder = map[string]func(a, b *Policy) bool{
	PolicyShareLinks: func(a, b *Policy) bool {
		return shareLinksRank(a.ShareLinks) >= shareLinksRank(b.ShareLinks)
	},
	PolicyShareLinkMaxDays:  func(a, b *Policy) bool { return a.ShareLinkMaxDays <= b.ShareLinkMaxDays },
	PolicyShareLinkMaxViews: func(a, b *Policy) bool { return a.ShareLinkMaxViews <= b.ShareLinkMaxViews },
	PolicyMinClient:         func(a, b *Policy) bool { return a.MinClient >= b.MinClient },
	PolicyDeviceStorage:     func(a, b *Policy) bool { return a.DeviceStorage != StorageAny || b.DeviceStorage == StorageAny },
	PolicySSHConfirm:        func(a, b *Policy) bool { return a.SSHConfirm || !b.SSHConfirm },
	PolicyBreachCheck:       func(a, b *Policy) bool { return !a.BreachCheck || b.BreachCheck },
	PolicyExport:            func(a, b *Policy) bool { return !a.Export || b.Export },
	PolicyAdminAccess:       func(a, b *Policy) bool { return !a.AdminAccess || b.AdminAccess },
	PolicyIcons:             func(a, b *Policy) bool { return a.Icons == IconsForbid || b.Icons == IconsAllow },
	PolicyIdP:               func(a, b *Policy) bool { return idpAtLeast(a.IdP, b.IdP) },
}

func shareLinksRank(v string) int {
	return slices.Index([]string{ShareLinksAllow, ShareLinksPassword, ShareLinksForbid}, v)
}

// idpAtLeast reports whether the IdP requirement a is at least as strict as b (nil: none).
func idpAtLeast(a, b *IdPPolicy) bool {
	if b == nil {
		return true
	}
	if a == nil {
		return false
	}
	if a.Issuer != b.Issuer {
		return false
	}
	if a.ClientID != b.ClientID {
		return false
	}
	if a.MaxAge > b.MaxAge {
		return false
	}
	return b.Group == "" || a.Group == b.Group
}
