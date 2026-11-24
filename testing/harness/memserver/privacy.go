package memserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Account deletion, export and audit per fetch (spec/05 §15), as server/ enforces them: the deletion is refused
// while the account is the only admin of a vault with other members or the only owner of an org with other admitted
// members; it removes the handle, envelopes, gossip, share and request links, machines, memberships, the vaults and orgs of
// which the account is the only member and the envelopes addressed to it, and keeps its account log only if a
// retained vault or org can name it (it was ever a member there) or holds an entry or head it authored; members of
// those vaults and orgs keep reading it. Every blob and envelope fetch is recorded; vault admins read the records of their vault.
// Deviation, documented: records carry no authority (memserver sessions have none) and are never purged.

// ErrBlocked is a deletion refused because of blockers (AD-4).
var ErrBlocked = errors.New("memserver: the account is the only admin or owner of a shared vault or org")

// Blocker is a vault or org that keeps an account from being deleted.
type Blocker struct {
	Org     bool
	ID      logs.ID
	Members int
}

// AccessRecord is one recorded fetch (AU-1).
type AccessRecord struct {
	Cursor  uint64
	At      uint64
	Account logs.ID // zero for a machine
	Machine logs.ID // zero for an account
	Owner   logs.ID // the account the record belongs to
	Vault   logs.ID // zero for account envelopes
	Kind    string  // "item", "attachment-chunk", "account-envelope", "vault-envelope", "machine-envelope"
	Object  logs.ID
	Number  uint64
}

// record appends an access record of the caller; the caller holds the lock.
func (c *Session) record(vault logs.ID, kind string, object logs.ID, number uint64) {
	r := AccessRecord{Cursor: uint64(len(c.s.access)) + 1, At: c.s.now(), Account: c.account, Owner: c.account,
		Vault: vault, Kind: kind, Object: object, Number: number}
	if owner, machine := c.s.owners[c.account]; machine {
		r.Account, r.Machine, r.Owner = logs.ID{}, c.account, owner
	}
	c.s.access = append(c.s.access, r)
}

// remember records that an account is a member of a vault or org (server/: app.past_members); the caller holds the
// lock.
func (s *Server) remember(account, id logs.ID) {
	if s.past[account] == nil {
		s.past[account] = map[logs.ID]bool{}
	}
	s.past[account][id] = true
}

// Deleted reports whether an account was deleted (sessions of it fail on server/).
func (s *Server) Deleted(account logs.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleted[account]
}

// Access returns every access record so far (for assertions).
func (s *Server) Access() []AccessRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.access)
}

// blockers lists what keeps the caller from being deleted; the caller holds the lock.
func (c *Session) blockers() []Blocker {
	var out []Blocker
	for id, v := range c.s.vaults {
		if v.roles[c.account] != RoleAdmin {
			continue
		}
		others, admins := 0, 0
		for a, r := range v.roles {
			if a == c.account {
				continue
			}
			others++
			if r == RoleAdmin {
				admins++
			}
		}
		if others > 0 && admins == 0 {
			out = append(out, Blocker{ID: id, Members: others})
		}
	}
	for id, o := range c.s.orgs {
		if o.roles[c.account] != OrgOwner {
			continue
		}
		others, owners := 0, 0
		for a, r := range o.roles {
			if a == c.account || !admitted(r) {
				continue
			}
			others++
			if r == OrgOwner {
				owners++
			}
		}
		if others > 0 && owners == 0 {
			out = append(out, Blocker{Org: true, ID: id, Members: others})
		}
	}
	slices.SortFunc(out, func(a, b Blocker) int { return compareIDs(a.ID, b.ID) })
	return out
}

func compareIDs(a, b logs.ID) int { return slices.Compare(a[:], b[:]) }

// DeletionBlockers returns what keeps the caller's account from being deleted (AD-4), sorted by id.
func (c *Session) DeletionBlockers(context.Context) []Blocker {
	defer c.lock()()
	return c.blockers()
}

// DeleteAccount deletes the caller's account if handle is its handle (the server checks the signed request over
// the stored handle, AD-1): blockers come back with ErrBlocked, a wrong handle is sync.ErrForbidden.
func (c *Session) DeleteAccount(_ context.Context, handle string) ([]Blocker, error) {
	defer c.lock()()
	if c.s.deleted[c.account] {
		return nil, sync.ErrForbidden
	}
	if b := c.blockers(); len(b) > 0 {
		return b, ErrBlocked
	}
	if c.s.handles[handle] != c.account {
		return nil, sync.ErrForbidden
	}
	me := c.account
	c.s.forgetEmergency(me)
	delete(c.s.handles, handle)
	delete(c.s.accts, me)
	for id, l := range c.s.links {
		if l.owner == me {
			delete(c.s.links, id)
		}
	}
	for id, l := range c.s.reqLinks {
		if l.owner == me {
			delete(c.s.reqLinks, id)
		}
	}
	for m, owner := range c.s.owners {
		if owner == me {
			delete(c.s.owners, m)
		}
	}
	for id, v := range c.s.vaults {
		if _, member := v.roles[me]; !member {
			continue
		}
		delete(v.roles, me)
		if len(v.roles) == 0 {
			delete(c.s.vaults, id)
			delete(c.s.logs, logs.LogID{Kind: logs.KindVault, ID: id})
			continue
		}
		v.envelopes = slices.DeleteFunc(v.envelopes, func(e shareEnvelope) bool { return e.recipient == me })
	}
	for id, o := range c.s.orgs {
		if _, member := o.roles[me]; !member {
			continue
		}
		delete(o.roles, me)
		if !slices.ContainsFunc(roleValues(o.roles), admitted) {
			delete(c.s.orgs, id)
			delete(c.s.logs, logs.LogID{Kind: logs.KindOrg, ID: id})
		}
	}
	c.s.access = slices.DeleteFunc(c.s.access, func(r AccessRecord) bool {
		_, vault := c.s.vaults[r.Vault]
		return r.Owner == me && !vault
	})
	if !c.pastRetained(me) && !c.authoredRetained(me) {
		delete(c.s.logs, logs.LogID{Kind: logs.KindAccount, ID: me})
	}
	c.s.forget(me)
	c.s.deleted[me] = true
	c.s.write()
	return nil, nil
}

func roleValues(m map[logs.ID]string) []string {
	out := make([]string, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

// authoredRetained reports whether an account authored an entry or head of a vault or org that still exists.
func (c *Session) authoredRetained(account logs.ID) bool {
	for id, v := range c.s.vaults {
		if authored(c.s.logs[logs.LogID{Kind: logs.KindVault, ID: id}], account) || authored(v.heads, account) {
			return true
		}
	}
	for id := range c.s.orgs {
		if authored(c.s.logs[logs.LogID{Kind: logs.KindOrg, ID: id}], account) {
			return true
		}
	}
	return false
}

// pastRetained reports whether an account was ever a member of a vault or org that still exists (its log can name
// the account).
func (c *Session) pastRetained(account logs.ID) bool {
	for id := range c.s.past[account] {
		_, vault := c.s.vaults[id]
		_, org := c.s.orgs[id]
		if vault || org {
			return true
		}
	}
	return false
}

// tombstoned reports whether other is a deleted account that was once a member of a vault or org the caller belongs
// to (AD-5: its account log stays readable there).
func (c *Session) tombstoned(other logs.ID) bool {
	if !c.s.deleted[other] {
		return false
	}
	for id := range c.s.past[other] {
		if v, ok := c.s.vaults[id]; ok {
			if _, member := v.roles[c.account]; member {
				return true
			}
		}
		if o, ok := c.s.orgs[id]; ok {
			if role, member := o.roles[c.account]; member && admitted(role) {
				return true
			}
		}
	}
	return false
}

// ExportServerData returns the caller's metadata as JSON in the format of server/ (EX-1), with the fields the
// memserver has.
func (c *Session) ExportServerData(context.Context) ([]byte, error) {
	defer c.lock()()
	type membership struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}
	doc := struct {
		Format  string            `json:"format"`
		Version int               `json:"version"`
		Account map[string]string `json:"account"`
		Vaults  []membership      `json:"vault_memberships"`
		Orgs    []membership      `json:"org_memberships"`
		Access  struct {
			Truncated bool           `json:"truncated"`
			Records   []AccessRecord `json:"records"`
		} `json:"access"`
	}{Format: "symbolon-server-export", Version: 1, Account: map[string]string{"id": hex.EncodeToString(c.account[:])}}
	for h, id := range c.s.handles {
		if id == c.account {
			doc.Account["handle"] = h
		}
	}
	for _, m := range sortedMemberships(c.s.vaults, func(v *vault) (string, bool) { r, ok := v.roles[c.account]; return r, ok }) {
		doc.Vaults = append(doc.Vaults, membership{hex.EncodeToString(m.ID[:]), m.Role})
	}
	for _, m := range sortedMemberships(c.s.orgs, func(o *org) (string, bool) { r, ok := o.roles[c.account]; return r, ok }) {
		doc.Orgs = append(doc.Orgs, membership{hex.EncodeToString(m.ID[:]), m.Role})
	}
	for _, r := range c.s.access {
		if r.Owner == c.account {
			doc.Access.Records = append(doc.Access.Records, r)
		}
	}
	return json.Marshal(doc)
}

// VaultAudit returns at most limit access records of a vault with cursors below before (0: the newest), newest
// first, and whether older ones follow. Only the vault's admins may read them.
func (c *Session) VaultAudit(_ context.Context, vault logs.ID, before uint64, limit int) ([]AccessRecord, bool, error) {
	defer c.lock()()
	if _, err := c.admin(vault); err != nil {
		return nil, false, err
	}
	var out []AccessRecord
	for i := len(c.s.access) - 1; i >= 0; i-- {
		r := c.s.access[i]
		if r.Vault != vault || (before > 0 && r.Cursor >= before) {
			continue
		}
		if len(out) == limit {
			return out, true, nil
		}
		out = append(out, r)
	}
	return out, false, nil
}
