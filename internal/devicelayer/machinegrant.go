package devicelayer

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// Machines that read a vault of the account without asking (05 §10), such as a symbolon-broker (22 BR-1).

// ErrMachineReads: the machine reads the vault already.
var ErrMachineReads = errors.New("devicelayer: the machine already reads this vault")

// VaultGrant lets a machine read a vault.
type VaultGrant struct {
	Request *machine.Request
	Typed   string // the fingerprint the user typed from the machine's output (MK-2)
	Vault   logs.ID
	Name    string // the vault's local name
	Waits   bool   // the machine waits for the answer to its request
	Now     uint64
}

// VaultAnswer is the admin's answer to a machine request: the vault it was granted (a hint only, MA-2).
type VaultAnswer struct {
	Vault logs.ID `cbor:"vault"`
}

// Readers returns the machines that read the vault.
func Readers(vl *logs.VaultLog) []*logs.VaultPrincipal {
	return slices.DeleteFunc(vl.Active(), func(p *logs.VaultPrincipal) bool { return p.Principal.Machine == nil })
}

func reads(vl *logs.VaultLog, id logs.ID) bool {
	return slices.ContainsFunc(Readers(vl), func(p *logs.VaultPrincipal) bool { return p.ID == id })
}

// GrantVault registers and pins the machine whose fingerprint the user typed (MA-1), appends the grant (VL-3), gives it access
// at the server (MA-5) and, if it waits, answers its request. A machine that reads the vault and still waits lacks the envelope
// of a run that broke off, which only a new grant brings: the old one is revoked first.
func (s *Session) GrantVault(ctx context.Context, m MachineDesk, g VaultGrant) error {
	id, bundle := g.Request.Machine, g.Request.Bundle
	if err := machine.MatchFingerprint(g.Typed, bundle.Kid()); err != nil {
		return err
	}
	if err := m.RegisterMachine(ctx, id, bundle); err != nil {
		return err
	}
	if err := s.Eng.PinMachine(id, bundle.Kid()); err != nil {
		return err
	}
	if reads(s.Eng.VaultLog(g.Vault), id) {
		if !g.Waits {
			return ErrMachineReads
		}
		if err := s.revokeMachine(ctx, g.Vault, id); err != nil {
			return err
		}
	}
	seq, envelope, err := s.appendGrant(ctx, g)
	if err != nil {
		return err
	}
	if err := m.GrantMachine(ctx, g.Vault, id); err != nil {
		return err
	}
	if _, err := s.Conn.PutMachineEnvelope(ctx, g.Vault, id, seq, envelope); err != nil || !g.Waits {
		return err
	}
	answer, _ := cbor.Marshal(VaultAnswer{Vault: g.Vault}) // fixed types always encode
	return m.CompleteMachineRequest(ctx, id, answer)
}

// appendGrant appends the grant to the vault log and returns its position and the envelope that it names.
func (s *Session) appendGrant(ctx context.Context, g VaultGrant) (uint64, []byte, error) {
	vl := s.Eng.VaultLog(g.Vault)
	var tks []crypto.Secret
	for ep := uint64(0); ep <= vl.Epoch(); ep++ {
		tk, err := s.Eng.Keys().TK(items.ID(g.Vault), ep)
		if err != nil {
			return 0, nil, err
		}
		tks = append(tks, tk)
	}
	identity, err := s.Eng.CurrentIdentity(ctx, s.D)
	if err != nil {
		return 0, nil, err
	}
	l := s.D.Log()
	entry, grant, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: g.Name, Identity: identity,
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: g.Request, Typed: g.Typed, TKs: tks, Now: g.Now})
	if err != nil {
		return 0, nil, err
	}
	return entry.Seq, grant.Envelope, s.Eng.AppendVault(ctx, g.Vault, []*logs.Entry{entry})
}

// RemoveMachine ends a machine of the account at the server and then takes from it the vaults that it reads, each with a new
// key (MA-5). What broke off can be repeated.
func (s *Session) RemoveMachine(ctx context.Context, m Machines, id logs.ID, vaults []logs.ID) error {
	accepted, err := AcceptedMachines(ctx, m)
	if err != nil {
		return err
	}
	if accepted[id] {
		if err := m.RevokeMachine(ctx, id); err != nil {
			return err
		}
	}
	for _, v := range vaults {
		if !reads(s.Eng.VaultLog(v), id) {
			continue
		}
		if err := s.revokeMachine(ctx, v, id); err != nil {
			return err
		}
	}
	return nil
}

// revokeMachine takes a vault from a machine; with sync.ErrMirror the entries are in the log.
func (s *Session) revokeMachine(ctx context.Context, vault, id logs.ID) error {
	if _, err := s.RevokeFrom(ctx, vault, []logs.ID{id}); !errors.Is(err, sync.ErrMirror) {
		return err
	}
	return nil
}
