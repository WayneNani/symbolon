package vaultapp

import (
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The names the user gives devices and security keys. A device or key of the account has its name in the personal vault, for
// all own devices (05 SH-8a); a key that only opens this device has it in the sealed copy beside its check (07 KS-9).

// keyName is the user's name of a key of this device, "" without one.
func (s *session) keyName(e securityKeyRecord) string {
	if e.Authority == nil {
		return s.keyNames[logs.HashOf(e.Credential)]
	}
	au, ok := s.d.Log().Authority(*e.Authority)
	if !ok {
		return ""
	}
	name, _ := s.givenName(au)
	return name
}

// RenameDevice names an active device or security key of the account.
func (b *Bindings) RenameDevice(deviceID, name string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.renameDevice(ctx, deviceID, name)
	})
	return err
}

func (s *session) renameDevice(ctx context.Context, deviceID, name string) error {
	name, ok := devicelayer.AuthorityName(name)
	if !ok {
		return CodeInvalid
	}
	a, err := s.active(deviceID)
	if err != nil {
		return err
	}
	return s.layer().RenameAuthority(ctx, a.ID, name)
}

// RenameSecurityKey names a key of this device (SecurityKeyView.ID): in the account if it is a key to the account.
func (b *Bindings) RenameSecurityKey(id, name string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) { return struct{}{}, s.renameKey(ctx, id, name) })
	return err
}

func (s *session) renameKey(ctx context.Context, id, name string) error {
	i := slices.IndexFunc(s.rec.SecurityKeys, func(e securityKeyRecord) bool { return e.id() == id })
	if i < 0 {
		return CodeNotFound
	}
	e := s.rec.SecurityKeys[i]
	if e.Authority != nil {
		return s.renameDevice(ctx, e.Authority.String(), name)
	}
	name, ok := devicelayer.AuthorityName(name)
	if !ok {
		return CodeInvalid
	}
	h := logs.HashOf(e.Credential)
	old, named := s.keyNames[h]
	s.keyNames[h] = name
	err := s.saveKeyChecks(s.checks)
	if err != nil {
		if delete(s.keyNames, h); named {
			s.keyNames[h] = old
		}
	}
	return err
}
