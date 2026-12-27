package devicelayer

import (
	"cmp"
	"context"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

// PersonalName is the name of the personal vault in commands and references.
const PersonalName = "personal"

// CheckVaultName reports whether a new vault may have this name (machine.ErrInvalid otherwise). References name a secrets
// vault in configuration files (05 §11), so only the name of a shared vault may have spaces inside.
func CheckVaultName(kind logs.VaultKind, name string) error {
	if kind == logs.VaultShared && strings.TrimSpace(name) == name {
		name = strings.ReplaceAll(name, " ", "-")
	}
	if name == PersonalName {
		return machine.ErrInvalid
	}
	return machine.CheckName(name)
}

// NewVault is a vault that CreateVault created.
type NewVault struct {
	ID logs.ID
	// Admins are the admins of the org that got the vault as well (13 PO-7).
	Admins []logs.ID
}

// CreateVault creates a vault owned by the account or an org (VL-1, VL-2), the name record inside a shared vault, which its
// members read, and the directory record in the personal vault. link tells the server the org of a vault whose org has an
// IdP policy (24 IP-15). The vault exists already if the error comes with an id: ErrSavedUnread for a record that was only
// not read back.
func (s *Session) CreateVault(ctx context.Context, name string, kind logs.VaultKind, org *logs.ID,
	link func(vault logs.ID)) (NewVault, error) {
	if err := s.Writable(); err != nil {
		return NewVault{}, err
	}
	v, err := s.Eng.CreateVault(ctx, s.D, kind, org)
	if err != nil {
		return NewVault{}, err
	}
	out := NewVault{ID: v}
	// A record that is saved but not read back must not leave a vault without the others. Each vault has a chain of its own.
	var named, listed Unread
	if kind == logs.VaultShared {
		if err := named.Next(s.AddRecord(ctx, v, TagVaultName, name, nil)); err != nil {
			return out, err
		}
	}
	if err := listed.Next(s.AddRecord(ctx, s.Personal(), TagVault, name,
		map[string]string{LabelVault: v.String()})); err != nil {
		return out, err
	}
	p, refused := s.Eng.HeldPolicy(v)
	if p != nil { // the vault of an org
		if p.IdP != nil {
			link(v)
		}
		if out.Admins, err = s.Eng.GrantAdmins(ctx, s.D, v); err != nil {
			return out, err
		}
	}
	return out, cmp.Or(refused, named.Err, listed.Err)
}

// AddRecord writes a new record into a vault.
func (s *Session) AddRecord(ctx context.Context, vault logs.ID, tag, name string, fields map[string]string) error {
	if err := s.Writable(); err != nil {
		return err
	}
	return s.WriteItem(ctx, vault, logs.NewID(), false, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return NewRecord(tag, name, fields), nil
	})
}

// Members returns the accounts of ids that hold a role in the vault at its validated head, without the own account: whom a
// removal of a group concerns.
func (s *Session) Members(vault logs.ID, ids []logs.ID) []logs.ID {
	vl := s.Eng.VaultLog(vault)
	var out []logs.ID
	for _, id := range ids {
		if r, _ := vl.RoleAt(id, vl.Head()); r != logs.RoleNone && id != s.D.Log().Account() {
			out = append(out, id)
		}
	}
	return out
}
