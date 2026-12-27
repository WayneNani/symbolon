package vaultapp

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Vaults and sharing in the apps (05 §8, §9): creating a vault, who holds it, granting and revoking, and the server's
// access records. The same operations as `symbolon vault create`, `share`, `unshare`, `vault audit` and `contact add`.

// VaultAccess is who holds a vault, for the view "Zugriff".
type VaultAccess struct {
	Name string `json:"name"`
	// Owner names the org or the other account that owns the vault; empty: the own account.
	Owner string `json:"owner"`
	// Manage: the own account is an admin and this device may write.
	Manage bool `json:"manage"`
	// Role is the own role.
	Role    string        `json:"role"`
	Members []VaultMember `json:"members"`
	// Machines counts the machines that read the vault; while there are any, no account can be added (05 MA-6).
	Machines int `json:"machines"`
	// Candidates are the contacts that can be added.
	Candidates []VaultPerson `json:"candidates"`
	// Groups are the groups of the account's orgs whose members can be added or removed together.
	Groups []VaultGroup `json:"groups"`
	// OfOrg: an org owns the vault, so that its members can ask for access. Responders may get in in an emergency.
	OfOrg      bool        `json:"ofOrg"`
	Responders []Responder `json:"responders"`
}

// VaultPerson is another account.
type VaultPerson struct {
	AccountID string `json:"accountId"`
	Name      string `json:"name"`
	// Pin is "verified", "tofu" or "seen" (PN-1).
	Pin string `json:"pin"`
}

// VaultMember is another account that holds the vault.
type VaultMember struct {
	VaultPerson
	Role string `json:"role"`
	// Until is the end of a temporary grant (15 TG-1), null for a permanent one.
	Until *string `json:"until"`
}

// VaultGroup is a group of an org. People are its members without the own account, Holding the ids of those that hold the vault.
type VaultGroup struct {
	OrgID   string        `json:"orgId"`
	GroupID string        `json:"groupId"`
	Name    string        `json:"name"`
	Org     string        `json:"org"`
	People  []VaultPerson `json:"people"`
	Holding []string      `json:"holding"`
}

// ExposedItem is an item that a removed account could read.
type ExposedItem struct {
	Title string `json:"title"`
	Type  string `json:"type"`
	// The key of an SSH key item (devicelayer.SSHExposure); empty for others and for a key that cannot be read.
	KeyType     string `json:"keyType"`
	Fingerprint string `json:"fingerprint"`
	Line        string `json:"line"`
}

// RemovalPreview is what a removal accepts beside it (05 RV-9): changes of the removed accounts that wait for a
// confirmation only they could give. Unknown: whether there are any cannot be shown.
type RemovalPreview struct {
	Changes []WaitingChange `json:"changes"`
	Unknown bool            `json:"unknown"`
}

// WaitingChange is a change to a vault that waits for its author.
type WaitingChange struct {
	Seq     uint64 `json:"seq"`
	Account string `json:"account"`
}

// VaultRead is an access record of the server (GetVaultAudit): a hint that nobody can check.
type VaultRead struct {
	At string `json:"at"`
	// Who names the account, or a machine by its short id (Machine is true).
	Who     string `json:"who"`
	Machine bool   `json:"machine"`
	// Kind is "item", "vault-envelope", "machine-envelope", "attachment-chunk" or "unknown".
	Kind string `json:"kind"`
	// Title is the item's title, or its short id.
	Title string `json:"title"`
}

// maxReads is the number of access records shown.
const maxReads = 100

// createVault creates a vault (devicelayer.Session.CreateVault) and returns its id. orgID is "" for a vault of the account.
func (s *session) createVault(ctx context.Context, name, kind, orgID string) (string, error) {
	k, ok := map[string]logs.VaultKind{"shared": logs.VaultShared, "secrets": logs.VaultSecrets}[kind]
	if !ok {
		return "", CodeInvalid
	}
	if devicelayer.CheckVaultName(k, name) != nil || slices.ContainsFunc(s.vaults, func(v *vaultInfo) bool { return v.name == name }) ||
		slices.ContainsFunc(s.anchorVaults(), func(v devicelayer.Vault) bool { return v.Name == name }) {
		return "", CodeNameTaken
	}
	var org *logs.ID
	if orgID != "" {
		if k != logs.VaultShared {
			return "", CodeInvalid
		}
		id, _ := parseID(orgID) // the engine refuses an org that this device does not know
		org = &id
	}
	v, err := s.layer().CreateVault(ctx, name, k, org, func(v logs.ID) {
		if conn, ok := s.conn.(sync.IdPTransport); ok {
			_ = conn.LinkVaultOrg(ctx, v, *org) // the next login repeats it (linkIdPVaults)
		}
	})
	return v.ID.String(), err
}

// managed returns a vault other accounts can hold. The engine decides who may change it.
func (s *session) managed(vaultID string) (logs.ID, error) {
	id, _ := parseID(vaultID)
	if _, ok := s.vault(id); !ok || id == s.personal() {
		return logs.ID{}, CodeNotFound
	}
	return id, nil
}

// vaultAccess describes who holds a vault.
func (s *session) vaultAccess(ctx context.Context, vaultID string) (VaultAccess, error) {
	id, err := s.managed(vaultID)
	if err != nil {
		return VaultAccess{}, err
	}
	info, _ := s.vault(id)
	vl, own := s.eng.VaultLog(id), s.d.Log().Account()
	role, _ := vl.RoleAt(own, vl.Head())
	out := VaultAccess{Name: info.name, Role: string(role), Manage: role == logs.RoleAdmin && s.writable() == nil,
		Members: []VaultMember{}, Candidates: []VaultPerson{}, Groups: []VaultGroup{},
		OfOrg: vl.Owner().Org != nil, Responders: s.responders(id)}
	owner := vl.Owner()
	switch {
	case owner.Org != nil:
		out.Owner = s.orgName(owner.Org.Org)
	case owner.Account.Account != own:
		out.Owner = s.accountName(owner.Account.Account)
	}
	for _, p := range vl.Active() {
		if p.Principal.Machine != nil {
			out.Machines++
			continue
		}
		if p.ID == own {
			continue
		}
		m := VaultMember{VaultPerson: s.person(p.ID), Role: string(p.RoleAt(vl.Head().Seq))}
		if p.Until != 0 {
			m.Until = ptr(iso(time.Unix(int64(p.Until), 0))) //nolint:gosec // G115: clock seconds
		}
		out.Members = append(out.Members, m)
	}
	slices.SortFunc(out.Members, func(a, b VaultMember) int { return byName(a.VaultPerson, b.VaultPerson) })
	if out.Manage {
		out.Groups = s.vaultGroups(ctx, id, owner.Org)
		out.Candidates = s.candidates(out.Members, owner.Org)
	}
	return out, nil
}

func (s *session) person(id logs.ID) VaultPerson {
	return VaultPerson{AccountID: id.String(), Name: s.accountName(id), Pin: pinState(s.eng, id)}
}

func byName(a, b VaultPerson) int {
	if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
		return c
	}
	return strings.Compare(a.AccountID, b.AccountID)
}

// candidates are the accounts that can be added: the members of the org that owns the vault (05 §8), else the contacts.
func (s *session) candidates(members []VaultMember, owner *logs.OrgRef) []VaultPerson {
	var inOrg func(id logs.ID) bool
	if owner != nil {
		o, _ := s.eng.Org(owner.Org) // the log of an org vault was synced with it
		inOrg = func(id logs.ID) bool {
			r, _ := o.RoleAt(id, o.Head())
			return r != logs.OrgNone
		}
	} else {
		inOrg = func(id logs.ID) bool { return s.contactName(id) != "" || pinState(s.eng, id) != "seen" }
	}
	out := []VaultPerson{}
	for _, p := range s.eng.State().Peers {
		id := p.Account.Account
		if inOrg(id) && !slices.ContainsFunc(members, func(m VaultMember) bool { return m.AccountID == id.String() }) {
			out = append(out, s.person(id))
		}
	}
	slices.SortFunc(out, byName)
	return out
}

// vaultGroups lists the named groups of the orgs the account recorded; for an org vault only those of its org.
func (s *session) vaultGroups(ctx context.Context, vault logs.ID, owner *logs.OrgRef) []VaultGroup {
	names := s.records(devicelayer.TagGroup)
	out := []VaultGroup{}
	for _, org := range s.anchorOrgs() {
		if owner != nil && owner.Org != org.ID {
			continue
		}
		o, err := s.eng.SyncOrg(ctx, org.ID)
		if err != nil {
			if o, _ = s.eng.Org(org.ID); o == nil {
				continue // not pinned: nothing of it is known
			}
		}
		for _, g := range o.Groups() {
			name, ok := devicelayer.NameOf(names, devicelayer.LabelGroup, g.ID)
			if !ok {
				name = shortID(g.ID)
			}
			v := VaultGroup{OrgID: org.ID.String(), GroupID: g.ID.String(), Name: name, Org: org.Name, Holding: []string{},
				People: []VaultPerson{}}
			for _, id := range g.Members {
				if id != s.d.Log().Account() {
					v.People = append(v.People, s.person(id))
				}
			}
			slices.SortFunc(v.People, byName)
			for _, id := range s.layer().Members(vault, g.Members) {
				v.Holding = append(v.Holding, id.String())
			}
			out = append(out, v)
		}
	}
	return out
}

// share grants a vault to a contact (05 §8), until an RFC 3339 time or "" for no end. CodeChanged: the account holds it already, given by another admin or device.
func (s *session) share(ctx context.Context, vaultID, accountID, role, until string) error {
	v, r, err := s.shareTarget(vaultID, role)
	if err != nil {
		return err
	}
	end, err := s.parseUntil(until)
	if err != nil {
		return err
	}
	id, _ := parseID(accountID)
	if err := s.eng.SyncVaultLog(ctx, v); err != nil {
		return err
	}
	if len(s.layer().Members(v, []logs.ID{id})) > 0 {
		return CodeChanged
	}
	return s.eng.Grant(ctx, s.d, v, []sync.Share{{Account: id, Role: r, Until: end}})
}

// shareGroup grants a vault to the members of a group who do not hold it yet. shown are the ids of the members the user saw:
// CodeChanged if the group has another one by now.
func (s *session) shareGroup(ctx context.Context, vaultID, orgID, groupID string, shown []string, role string) error {
	v, r, err := s.shareTarget(vaultID, role)
	if err != nil {
		return err
	}
	org, _ := parseID(orgID)
	group, _ := parseID(groupID)
	_, err = s.eng.GrantGroup(ctx, s.d, v, org, group, r, ids(shown)) // sync.ErrStale is CodeChanged
	return err
}

func (s *session) shareTarget(vaultID, role string) (logs.ID, logs.Role, error) {
	r := logs.Role(role)
	if !slices.Contains([]logs.Role{logs.RoleRead, logs.RoleWrite, logs.RoleAdmin}, r) {
		return logs.ID{}, "", CodeInvalid
	}
	v, err := s.managed(vaultID)
	return v, r, err
}

// holders resolves the accounts of a removal: only those that hold the vault.
func (s *session) holders(vaultID string, accountIDs []string) (logs.ID, []logs.ID, error) {
	v, err := s.managed(vaultID)
	held := s.layer().Members(v, ids(accountIDs)) // none without a vault
	if len(held) == 0 {
		return logs.ID{}, nil, cmp.Or(err, error(CodeNotFound))
	}
	return v, held, nil
}

// ids parses account ids; what is no id is left out.
func ids(texts []string) []logs.ID {
	out := []logs.ID{}
	for _, t := range texts {
		if id, ok := parseID(t); ok {
			out = append(out, id)
		}
	}
	return out
}

// previewRemoval shows what a removal accepts (05 RV-9).
func (s *session) previewRemoval(ctx context.Context, vaultID string, accountIDs []string) (RemovalPreview, error) {
	v, ids, err := s.holders(vaultID, accountIDs)
	if err != nil {
		return RemovalPreview{}, err
	}
	return s.waitingChanges(ctx, v, ids), nil
}

// waitingChanges are the changes of accounts to a vault that wait for them.
func (s *session) waitingChanges(ctx context.Context, vault logs.ID, accounts []logs.ID) RemovalPreview {
	out := RemovalPreview{Changes: []WaitingChange{}}
	heads, err := s.eng.HeadsOf(ctx, vault, accounts)
	out.Unknown = err != nil // the removal checks everything itself
	for _, h := range heads {
		out.Changes = append(out.Changes, WaitingChange{Seq: h.Seq, Account: s.personName(h.Account)})
	}
	return out
}

// unshare revokes accounts from a vault, rotates its key (05 §9) and returns the items they could read.
func (s *session) unshare(ctx context.Context, vaultID string, accountIDs []string) ([]ExposedItem, error) {
	v, ids, err := s.holders(vaultID, accountIDs)
	if err != nil {
		return nil, err
	}
	var changed []items.ID
	err = s.asking(ctx, func() (err error) {
		changed, err = s.layer().RevokeFrom(ctx, v, ids)
		return err
	})
	out := []ExposedItem{}
	for _, e := range s.layer().Exposed(v, changed) {
		out = append(out, exposedItem(e))
	}
	return out, err
}

func exposedItem(e devicelayer.Exposed) ExposedItem {
	return ExposedItem{Title: e.Title, Type: e.Type, KeyType: e.SSH.Type, Fingerprint: e.SSH.Fingerprint, Line: e.SSH.Line}
}

// vaultReads lists the newest access records of a vault as the server reports them.
func (s *session) vaultReads(ctx context.Context, vaultID string) ([]VaultRead, error) {
	id, _ := parseID(vaultID)
	if _, ok := s.vault(id); !ok {
		return nil, CodeNotFound
	}
	recs, err := s.conn.VaultAudit(ctx, id, maxReads)
	if err != nil {
		return nil, err
	}
	out := make([]VaultRead, 0, len(recs))
	for _, r := range recs {
		v := VaultRead{At: iso(r.At), Who: s.personName(r.Account), Kind: r.Kind,
			Title: s.titleOf(key{vault: id, item: r.Object})}
		if r.Machine != (logs.ID{}) {
			v.Who, v.Machine = shortID(r.Machine), true
		}
		out = append(out, v)
	}
	return out, nil
}

// addContact makes the account with a handle a contact (02 PN-1) named like it. A changed key is CodeKeyChanged, the own
// account CodeInvalid, a handle that names another contact CodeNameTaken: a typing mistake, or the server gives a contact's
// name to somebody else.
func (s *session) addContact(ctx context.Context, handle string) (ContactView, error) {
	if err := s.writable(); err != nil {
		return ContactView{}, err
	}
	id, err := s.app.cfg.Net.Resolve(ctx, s.rec.Server, handle)
	if err != nil {
		return ContactView{}, err
	}
	if id == s.d.Log().Account() {
		return ContactView{}, CodeInvalid
	}
	if s.contactName(id) == "" && !s.freeName(handle) {
		return ContactView{}, CodeNameTaken
	}
	pin, err := s.eng.Contact(ctx, id)
	if err != nil {
		return ContactView{}, err
	}
	if err := s.layer().RecordContact(ctx, handle, pin.Account); err != nil {
		return ContactView{}, err
	}
	return *s.contact(id), nil
}

// contact returns the view of an account that this device knows, nil for any other.
func (s *session) contact(id logs.ID) *ContactView {
	for _, c := range s.contacts() {
		if c.AccountID == id.String() {
			return &c
		}
	}
	return nil
}

// changing runs fn, which changes who holds which vault, and syncs, so that every view follows, also after an error that may
// have come when the change was in the log already. A failure of the sync shows in the sync status; what fn did stands. A
// device that may not write is refused before.
func changing[T any](b *Bindings, fn func(ctx context.Context, s *session) (T, error)) (T, error) {
	return on(b, func(ctx context.Context, s *session) (T, error) {
		if err := s.writable(); err != nil {
			var none T
			return none, err
		}
		v, err := fn(ctx, s)
		if refused := Code(""); errors.As(err, &refused) && refused != CodeChanged && refused != CodeNotFound {
			return v, err // refused before anything was sent, and not because what the user saw is old
		}
		b.app.syncLocked(ctx) // it loads the keys of the SSH agent, too
		if errors.Is(err, devicelayer.ErrSavedUnread) || errors.Is(err, sync.ErrMirror) {
			err = nil // the change is in the log
		}
		return v, err
	})
}

func follow(b *Bindings, fn func(ctx context.Context, s *session) error) error {
	_, err := changing(b, func(ctx context.Context, s *session) (struct{}, error) { return struct{}{}, fn(ctx, s) })
	return err
}

// CreateVault creates a vault and returns its id: kind "shared" for items or "secrets" for programs, owned by the org
// orgID ("" for the own account). "name-taken" for a name that is not allowed or taken.
func (b *Bindings) CreateVault(name, kind, orgID string) (string, error) {
	return changing(b, func(ctx context.Context, s *session) (string, error) { return s.createVault(ctx, name, kind, orgID) })
}

// GetVaultAccess describes who holds a vault and who can be added.
func (b *Bindings) GetVaultAccess(vaultID string) (VaultAccess, error) {
	return on(b, func(ctx context.Context, s *session) (VaultAccess, error) { return s.vaultAccess(ctx, vaultID) })
}

// ShareVault grants a vault to a contact: role "read", "write" or "admin" (never for a time), until an RFC 3339 time or ""
// for no end. "changed" if the contact holds it already.
func (b *Bindings) ShareVault(vaultID, accountID, role, until string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.share(ctx, vaultID, accountID, role, until) })
}

// ShareVaultWithGroup grants a vault to the members of a group who do not hold it yet; accountIDs are the members the user
// saw. "changed" if the group has another one by now.
func (b *Bindings) ShareVaultWithGroup(vaultID, orgID, groupID string, accountIDs []string, role string) error {
	return follow(b, func(ctx context.Context, s *session) error {
		return s.shareGroup(ctx, vaultID, orgID, groupID, accountIDs, role)
	})
}

// PreviewUnshare shows what the removal of accounts from a vault accepts beside it.
func (b *Bindings) PreviewUnshare(vaultID string, accountIDs []string) (RemovalPreview, error) {
	return on(b, func(ctx context.Context, s *session) (RemovalPreview, error) {
		return s.previewRemoval(ctx, vaultID, accountIDs)
	})
}

// UnshareVault removes accounts from a vault, changes its key and returns the items they could read.
func (b *Bindings) UnshareVault(vaultID string, accountIDs []string) ([]ExposedItem, error) {
	return changing(b, func(ctx context.Context, s *session) ([]ExposedItem, error) {
		return s.unshare(ctx, vaultID, accountIDs)
	})
}

// GetVaultReads lists the newest access records of a vault, newest first; only its admins may read them ("invalid").
func (b *Bindings) GetVaultReads(vaultID string) ([]VaultRead, error) {
	return on(b, func(ctx context.Context, s *session) ([]VaultRead, error) { return s.vaultReads(ctx, vaultID) })
}

// AddContact makes the account with a handle at the own server a contact (02 PN-1). The user compares the safety number next.
func (b *Bindings) AddContact(handle string) (ContactView, error) {
	return on(b, func(ctx context.Context, s *session) (ContactView, error) { return s.addContact(ctx, handle) })
}
