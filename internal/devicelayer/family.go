package devicelayer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Orgs and families (05 §8, 13): what the CLI and the apps do with an org beside the engine's operations.

// CheckLocalName reports whether an org or a group may have this name on the own devices (machine.ErrInvalid otherwise):
// spaces are allowed inside, "/" and "@" are not, because commands write org/group.
func CheckLocalName(name string) error { return CheckVaultName(logs.VaultShared, name) }

// CreateOrg creates an org of the own account (OL-1) and records its name.
func (s *Session) CreateOrg(ctx context.Context, name string) (logs.OrgRef, error) {
	if err := s.Writable(); err != nil {
		return logs.OrgRef{}, err
	}
	ref, err := s.Eng.CreateOrg(ctx, s.D)
	if err != nil {
		return logs.OrgRef{}, err
	}
	return ref, s.recordOrg(ctx, name, ref)
}

// JoinOrg redeems an invitation (05 §8) and records the org under name, unless a record names it already. known is false
// for an org that this device keeps from an earlier membership (sync.ErrInvited): it is used again after the admission.
func (s *Session) JoinOrg(ctx context.Context, inv sync.Invitation, name string, recorded bool) (known bool, err error) {
	if err := s.Writable(); err != nil {
		return false, err
	}
	if err := s.Eng.JoinOrg(ctx, inv); err != nil {
		return false, err
	}
	_, known = s.Eng.Org(inv.Org.Org)
	if recorded {
		return known, nil
	}
	return known, s.recordOrg(ctx, name, inv.Org)
}

// recordOrg records an org with its genesis hash, so that a device that joins without a handover can pin the org from the
// personal vault (PN-4, 07 §2; OI-83).
func (s *Session) recordOrg(ctx context.Context, name string, ref logs.OrgRef) error {
	return s.AddRecord(ctx, s.Personal(), TagOrg, name,
		map[string]string{LabelOrg: ref.Org.String(), LabelGenesis: ref.Genesis.String()})
}

// SetGroup sets the members and managers of a group (OL-3) and records its name, unless a record names it already. shown is
// empty or the head of the org log that the user saw (sync.ErrStale with another one).
func (s *Session) SetGroup(ctx context.Context, org, group logs.ID, name string, recorded bool, members, managers []logs.ID,
	shown ...logs.LogRef) error {
	if err := s.Writable(); err != nil {
		return err
	}
	if err := s.Eng.SetGroup(ctx, s.D, org, group, members, managers, shown...); err != nil {
		return err
	}
	if recorded {
		return nil
	}
	return s.AddRecord(ctx, s.Personal(), TagGroup, name, map[string]string{LabelOrg: org.String(), LabelGroup: group.String()})
}

// VaultRemoval is what an offboarding did with one vault of the org.
type VaultRemoval struct {
	// Kept: the member still holds the vault, because the own account is not its admin.
	Kept bool
	// Revoked: this run removed the member.
	Revoked bool
	// Items are the items the member could read, if the own account removed the member, now or in a run that broke off
	// before it recorded them.
	Items []items.ID
}

// OffboardVault removes a member who leaves an org from one of its vaults and records what the member could read (13 OB-1). It
// is derived from the validated log, so running it again continues (OB-2): the list does not depend on which run revoked.
// records are the offboarding records so far, revoke removes the member (RevokeFrom, with the questions of the client).
func (s *Session) OffboardVault(ctx context.Context, org, member logs.ID, vault Vault, records []Record,
	revoke func() ([]items.ID, error)) (VaultRemoval, error) {
	vl, own := s.Eng.VaultLog(vault.ID), s.D.Log().Account()
	if len(s.Members(vault.ID, []logs.ID{member})) == 0 {
		recorded := slices.ContainsFunc(Offboardings(records, org, member), func(r Record) bool {
			v, _ := r.ID(LabelVault)
			return v == vault.ID
		})
		// A vault from which another admin revoked the member is that admin's record.
		if recorded || !revokedBy(vl, member, own) {
			return VaultRemoval{}, nil
		}
		// Every item of the accepted head (05 RV-1), also items added since the revocation: a superset is safe.
		var all []items.ID
		for _, t := range s.Eng.VaultState(vault.ID).Triples() {
			all = append(all, t.Item)
		}
		return VaultRemoval{Items: all}, s.recordRotation(ctx, org, member, vault, all)
	}
	if r, _ := vl.RoleAt(own, vl.Head()); r != logs.RoleAdmin {
		return VaultRemoval{Kept: true}, nil
	}
	changed, err := revoke()
	if err != nil {
		return VaultRemoval{}, err
	}
	return VaultRemoval{Revoked: true, Items: changed}, s.recordRotation(ctx, org, member, vault, changed)
}

// Offboardings returns the offboarding records of a member of an org.
func Offboardings(records []Record, org, member logs.ID) []Record {
	var out []Record
	for _, r := range records {
		o, _ := r.ID(LabelOrg)
		m, _ := r.ID(LabelMember)
		if o == org && m == member {
			out = append(out, r)
		}
	}
	return out
}

// Rotation is what a member could read in a vault, from an offboarding record; its Name is the vault's.
func Rotation(r Record) []Exposed {
	var out []Exposed
	for _, f := range r.Fields {
		if !strings.HasPrefix(f.Label, LabelRotation) {
			continue
		}
		for line := range strings.Lines(f.Value) {
			var e Exposed
			if json.Unmarshal([]byte(line), &e) == nil { // written by recordRotation
				out = append(out, e)
			}
		}
	}
	return out
}

// revokedBy reports whether the last revoke of principal in a validated vault log was signed by account (vault-log
// entries carry one signer).
func revokedBy(vl *logs.VaultLog, principal, account logs.ID) bool {
	by := false
	for _, e := range vl.Entries() {
		if e.Type != logs.TypeRevoke {
			continue
		}
		var b logs.RevokeBody
		_ = cbor.Unmarshal(e.Body, &b) // validated by the replay (VL-3)
		if b.Principal != principal {
			continue
		}
		by = e.Signers[0].Account == account
	}
	return by
}

// recordRotation stores what an offboarded member could read in a vault in the personal vault (OB-2): one item per line, in as
// many fields as the list needs (items.MaxFieldValue).
func (s *Session) recordRotation(ctx context.Context, org, member logs.ID, vault Vault, changed []items.ID) error {
	fields := map[string]string{LabelOrg: org.String(), LabelMember: member.String(), LabelVault: vault.ID.String()}
	label := LabelRotation
	for _, e := range s.Exposed(vault.ID, changed) {
		line, _ := json.Marshal(e) // texts and a flag
		if len(fields[label])+len(line) >= items.MaxFieldValue {
			label = fmt.Sprintf("%s %04d", LabelRotation, len(fields))
		}
		fields[label] += string(line) + "\n"
	}
	return s.AddRecord(ctx, s.Personal(), TagOffboarding, vault.Name, fields)
}

// What a directory suggests for an account (24 DS-1).
const (
	SuggestNoAccount = "no-account" // no account with this handle: an operator invite creates one
	SuggestInvite    = "invite"
	SuggestAdmit     = "admit"    // redeemed an invitation
	SuggestOffboard  = "offboard" // a member who is not in the directory
)

// DirectorySuggestion is a difference between a directory and the members of an org. Handle is what the directory says,
// empty for SuggestOffboard; Account is unset for SuggestNoAccount.
type DirectorySuggestion struct {
	Kind    string
	Handle  string
	Account logs.ID
}

// CompareDirectory compares the user names of a directory with the validated org log; the own account is never suggested. Nothing
// is changed: every membership change stays a signed entry of an admin after the safety-number check (24 DS-1).
func CompareDirectory(o *logs.OrgLog, own logs.ID, names []string, invites []sync.OrgInvite,
	resolve func(handle string) (logs.ID, error)) ([]DirectorySuggestion, error) {
	var out []DirectorySuggestion
	listed, applicants := map[logs.ID]bool{own: true}, sync.Applicants(o, invites)
	for _, handle := range names {
		id, err := resolve(handle)
		if errors.Is(err, sync.ErrNotFound) {
			out = append(out, DirectorySuggestion{Kind: SuggestNoAccount, Handle: handle})
			continue
		}
		if err != nil {
			return nil, err
		}
		listed[id] = true
		if r, _ := o.RoleAt(id, o.Head()); r != logs.OrgNone {
			continue
		}
		kind := SuggestInvite
		if slices.Contains(applicants, id) {
			kind = SuggestAdmit
		}
		out = append(out, DirectorySuggestion{Kind: kind, Handle: handle, Account: id})
	}
	for _, m := range o.Members() {
		if !listed[m.Ref.Account] {
			out = append(out, DirectorySuggestion{Kind: SuggestOffboard, Account: m.Ref.Account})
		}
	}
	return out, nil
}
