package sync

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Team (spec/13): quorum changes above threshold 1 through the proposal relay (QU-5, QR-3…QR-7), org policies
// enforced by this client (PO-4…PO-7) and the account logs the admin views summarise (AV-1).

// Errors of the proposal relay.
const (
	// ErrStale: the proposal's base is no longer the head of the validated org log; it can never land (QR-4).
	ErrStale Error = "sync: the proposal is stale (the org log moved on)"
	// ErrExpired: the proposal's expiry has passed by this client's clock; it is not signed or appended (QU-4).
	ErrExpired Error = "sync: the proposal has expired"
)

// Status of a relayed proposal against the validated org log (13 QR-4).
const (
	ProposalOpen    = "open"
	ProposalStale   = "stale"
	ProposalExpired = "expired"
	ProposalInvalid = "invalid"
)

// QuorumOutcome is the result of a quorum change: appended at once (threshold 1, or the last approval), or pending
// as a relay proposal with the number of valid approvals so far and the threshold.
type QuorumOutcome struct {
	Proposal  ID // the relay proposal (zero when the change was appended without one)
	Appended  bool
	Approvals int
	Threshold uint64
}

// ProposalView is a relayed proposal as this client checked it (13 QR-4, AV-3): the decoded proposal (nil if it does
// not decode), its status and the reason, the distinct owners and admins whose approvals verified, the number of
// approvals that failed (forged, replayed or re-based) and the threshold.
type ProposalView struct {
	ID        ID
	Proposal  *logs.Proposal
	Status    string
	Err       error
	Approvers []ID
	Forged    int
	Threshold uint64
	valid     []*logs.Approval
}

// quorumIdentity returns the identity of a device that may propose or approve a quorum change: a confirmed device
// only (AL-12, UC-2). An emergency-activated device is unconfirmed until the owner's device or the history check
// confirms it (12 EA-25), so emergency access alone never adds an approval (13 QR-5).
func quorumIdentity(d *account.Device) (*crypto.AuthorityKeys, error) { return writerOf(d) }

// ownSigner returns the own signer element at the account-log head (SR-2).
func (e *Engine) ownSigner() logs.Signer {
	l := e.cfg.Account.Log()
	return logs.Signer{Account: l.Account(), Ref: l.Head()}
}

// propose stores a quorum change as a relay proposal at the head of the validated org log with the own approval
// (13 QR-3): fresh id, time = now, expiry ProposalTTL later; the change is checked against the state first.
func (e *Engine) propose(ctx context.Context, o *logs.OrgLog, c orgChange, identity *crypto.AuthorityKeys) (QuorumOutcome, error) {
	org := o.ID().ID
	last, _ := o.Entry(o.Len() - 1) // a synced org log holds its genesis
	now := e.now()
	p := logs.NewProposal(o.ID(), c.typ, must(cbor.Marshal(c.body)), last.Ref(), logs.NewID(), now+ProposalTTL, now)
	if err := o.CheckProposal(p); err != nil {
		return QuorumOutcome{}, err
	}
	if err := e.cfg.Transport.PutOrgProposal(ctx, org, p.Proposal, p.Encode(), p.Expiry); err != nil {
		return QuorumOutcome{}, err
	}
	if err := e.cfg.Transport.PutOrgApproval(ctx, org, p.Proposal, p.Approve(identity, e.ownSigner())); err != nil {
		return QuorumOutcome{}, err
	}
	return QuorumOutcome{Proposal: p.Proposal, Approvals: 1, Threshold: o.Threshold()}, nil
}

// SetThreshold changes the quorum threshold of an org (set-threshold, quorum, OL-2, 13 QR-1).
func (e *Engine) SetThreshold(ctx context.Context, d *account.Device, org ID, threshold uint64) (QuorumOutcome, error) {
	return e.orgChange(ctx, d, org, func(*logs.OrgLog) orgChange {
		return orgChange{typ: logs.TypeSetThreshold, body: logs.SetThresholdBody{Threshold: threshold}, quorum: true}
	})
}

// SetPolicy replaces the policy of an org (set-policy, quorum, OL-7, 13 PO-1): every key of v1 with its value in p.
func (e *Engine) SetPolicy(ctx context.Context, d *account.Device, org ID, p *logs.Policy) (QuorumOutcome, error) {
	return e.orgChange(ctx, d, org, func(*logs.OrgLog) orgChange {
		return orgChange{typ: logs.TypeSetPolicy, body: p.Body(), quorum: true}
	})
}

// SetPolicyAt is SetPolicy for a policy that was compared with the one at base (13 QR-3): when the synced org log has
// another head, nothing is signed and the error is ErrStale, so that the change of another admin is not replaced
// unseen.
func (e *Engine) SetPolicyAt(ctx context.Context, d *account.Device, org ID, base LogRef, p *logs.Policy) (QuorumOutcome, error) {
	return e.orgChange(ctx, d, org, func(*logs.OrgLog) orgChange {
		return orgChange{typ: logs.TypeSetPolicy, body: p.Body(), quorum: true, base: &base}
	})
}

// Proposals returns the relayed proposals of an org as this client checks them against its validated org log (13
// QR-4, AV-3), in the relay's order. Only the org's owners and admins may list them (the relay refuses others).
func (e *Engine) Proposals(ctx context.Context, org ID) ([]ProposalView, error) {
	var out []ProposalView
	err := e.run(ctx, func(w *ClientState) error {
		o, list, err := e.relayed(ctx, w, org)
		if err != nil {
			return err
		}
		for _, r := range list {
			out = append(out, e.view(o, r))
		}
		return nil
	})
	return out, err
}

// relayed syncs an org log and lists its relayed proposals.
func (e *Engine) relayed(ctx context.Context, w *ClientState, org ID) (*logs.OrgLog, []RelayedProposal, error) {
	o, err := e.syncOrg(ctx, w, org)
	if err != nil {
		return nil, nil, err
	}
	list, err := e.cfg.Transport.ListOrgProposals(ctx, org)
	return o, list, err
}

// view checks one relayed proposal and, if it is open, its approvals (13 QR-4).
func (e *Engine) view(o *logs.OrgLog, r RelayedProposal) ProposalView {
	v := ProposalView{ID: r.ID, Threshold: o.Threshold(), Status: ProposalInvalid}
	p, err := logs.DecodeProposal(r.Payload)
	if err != nil {
		v.Err = err
		return v
	}
	v.Proposal = p
	if p.Proposal != r.ID {
		v.Err = ErrMalformed // the relay lists it under another id
		return v
	}
	v.Status, v.Err = proposalStatus(o, p, e.now())
	if v.Status != ProposalOpen {
		return v
	}
	seen := map[ID]bool{}
	for _, ra := range r.Approvals {
		a, ok := checkedApproval(o, p, ra)
		if !ok {
			v.Forged++
			continue
		}
		if seen[a.Signer.Account] {
			continue
		}
		seen[a.Signer.Account] = true
		v.valid = append(v.valid, a)
		v.Approvers = append(v.Approvers, a.Signer.Account)
	}
	return v
}

// proposalStatus classifies a decoded proposal (13 QR-4): stale (base is not the head), invalid, expired or open.
func proposalStatus(o *logs.OrgLog, p *logs.Proposal, now uint64) (string, error) {
	err := o.CheckProposal(p)
	if errors.Is(err, logs.ErrChain) {
		return ProposalStale, err
	}
	if err != nil {
		return ProposalInvalid, err
	}
	if p.Expiry <= now {
		return ProposalExpired, ErrExpired
	}
	return ProposalOpen, nil
}

// checkedApproval decodes and checks one relayed approval (13 QR-4).
func checkedApproval(o *logs.OrgLog, p *logs.Proposal, ra RelayedApproval) (*logs.Approval, bool) {
	a, err := logs.DecodeApproval(ra.Payload)
	if err != nil {
		return nil, false
	}
	if o.CheckApproval(p, a) != nil {
		return nil, false
	}
	return a, true
}

// Approve approves an open relayed proposal of an org with the own identity (13 QR-5) and, once valid approvals of
// threshold distinct owners and admins exist, assembles and appends the entry, performs its follow-ups and deletes
// the relay proposal (QR-6). The caller has shown the decoded proposal (QU-4). An own valid approval is not signed
// again. A proposal the relay does not list is ErrNotFound; a stale one ErrStale, an expired one ErrExpired, an
// invalid one its validation error.
func (e *Engine) Approve(ctx context.Context, d *account.Device, org, proposal ID) (QuorumOutcome, error) {
	var out QuorumOutcome
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := quorumIdentity(d)
		if err != nil {
			return err
		}
		o, list, err := e.relayed(ctx, w, org)
		if err != nil {
			return err
		}
		v, err := e.openProposal(o, list, proposal)
		if err != nil {
			return err
		}
		if !e.approvedBy(v) {
			raw := v.Proposal.Approve(identity, e.ownSigner())
			if err := e.cfg.Transport.PutOrgApproval(ctx, org, proposal, raw); err != nil {
				return err
			}
			a, _ := logs.DecodeApproval(raw) // built above
			v.valid = append(v.valid, a)
		}
		out = QuorumOutcome{Proposal: proposal, Approvals: len(v.valid), Threshold: v.Threshold}
		if uint64(len(v.valid)) < v.Threshold {
			return nil
		}
		if err := e.appendOrg(ctx, w, o, v.Proposal.Entry(v.valid), quorumAccounts(v.Proposal)); err != nil {
			return err
		}
		out.Appended = true
		_ = e.cfg.Transport.DeleteOrgProposal(ctx, org, proposal) // a relay proposal left behind is stale (QR-4)
		return nil
	})
	return out, err
}

// openProposal finds a relayed proposal and checks that it is open.
func (e *Engine) openProposal(o *logs.OrgLog, list []RelayedProposal, proposal ID) (ProposalView, error) {
	for _, r := range list {
		if r.ID != proposal {
			continue
		}
		v := e.view(o, r)
		switch v.Status {
		case ProposalOpen:
			return v, nil
		case ProposalStale:
			return v, errors.Join(ErrStale, v.Err)
		default:
			return v, v.Err
		}
	}
	return ProposalView{}, ErrNotFound
}

// approvedBy reports whether the own account is among the valid approvers.
func (e *Engine) approvedBy(v ProposalView) bool {
	own := e.ownAccount()
	for _, a := range v.Approvers {
		if a == own {
			return true
		}
	}
	return false
}

// quorumAccounts returns the accounts whose mirror role a quorum change may change (SH-1): the member named by
// add-member, remove-member and set-role. The body was validated (CheckProposal).
func quorumAccounts(p *logs.Proposal) []ID {
	switch p.Type {
	case logs.TypeAddMember:
		b := logs.CheckedBody[logs.AddMemberBody](p.Body)
		return []ID{b.Member.Account}
	case logs.TypeRemoveMember:
		b := logs.CheckedBody[logs.RemoveMemberBody](p.Body)
		return []ID{b.Member}
	case logs.TypeSetRole:
		b := logs.CheckedBody[logs.OrgSetRoleBody](p.Body)
		return []ID{b.Member}
	default:
		return nil
	}
}

// Withdraw deletes a relayed proposal (13 QR-7). With cancel the own account also appends an anchor to the org log,
// so that the proposal's base is no longer the head and approvals the relay may keep can never land.
func (e *Engine) Withdraw(ctx context.Context, d *account.Device, org, proposal ID, cancel bool) error {
	return e.run(ctx, func(w *ClientState) error {
		err := e.cfg.Transport.DeleteOrgProposal(ctx, org, proposal)
		if !errors.Is(err, ErrNotFound) {
			if err != nil {
				return err
			}
		}
		if !cancel {
			return nil
		}
		_, err = e.orgOp(ctx, w, org, d, func(*logs.OrgLog) orgChange {
			return orgChange{typ: logs.TypeAnchor, body: logs.AnchorBody{}}
		})
		return err
	})
}

// ---- Policies (13 §3) ----

// VaultPolicy syncs a vault's log and returns the policy of the org that owns it, or nil for a vault owned by an
// account. A policy this client does not support (PO-4, PO-5: logs.ErrUnsupportedPolicy) or a device storage class
// the policy excludes (logs.ErrPolicy) is an error: the vault must not be used (fail closed).
func (e *Engine) VaultPolicy(ctx context.Context, vault ID) (*logs.Policy, error) {
	var out *logs.Policy
	err := e.run(ctx, func(w *ClientState) error {
		v := e.vault(vault)
		if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
			return err
		}
		p, err := e.vaultPolicy(v.log)
		out = p
		return err
	})
	return out, err
}

// vaultPolicy returns the policy that governs a validated vault log (nil for account-owned vaults) after checking
// that this client may use the vault under it (PO-4, PO-5, device_storage).
func (e *Engine) vaultPolicy(v *logs.VaultLog) (*logs.Policy, error) {
	ref := v.Owner().Org
	if ref == nil {
		return nil, nil
	}
	o, err := e.org(*ref)
	if err != nil {
		return nil, err
	}
	p := o.Policy()
	if err := e.policyAllows(ref.Org, p); err != nil {
		return nil, err
	}
	return p, nil
}

// policyAllows checks that this client may use the vaults of an org under its policy: supported (PO-4, PO-5), a
// recent IdP login when the policy has idp (spec/24 IP-17) and, with device_storage "hardware", the own device
// authority registered with storage class hardware (DV-2).
func (e *Engine) policyAllows(org ID, p *logs.Policy) error {
	if err := p.Supported(); err != nil {
		return err
	}
	if err := e.idpAllows(org, p.IdP); err != nil {
		return err
	}
	if p.DeviceStorage != logs.StorageHardware {
		return nil
	}
	a, ok := e.cfg.Account.Log().Authority(e.cfg.Holder)
	if !ok {
		return logs.ErrPolicy
	}
	if a.Storage != logs.StorageHardware {
		return logs.ErrPolicy
	}
	return nil
}

// GrantAdmins grants role admin in an org vault that the own account administers to every owner and admin of the
// org that is not a principal yet, when the org's policy sets admin_access (13 PO-7). Grants follow Grant (contacts,
// OL-4, envelopes). It returns the accounts granted; nothing for account-owned vaults, without admin_access or when
// the own account is not an admin of the vault.
func (e *Engine) GrantAdmins(ctx context.Context, d *account.Device, vault ID) ([]ID, error) {
	var granted []ID
	err := e.run(ctx, func(w *ClientState) error {
		v := e.vault(vault)
		if err := e.syncVaultLog(ctx, w, vault, v); err != nil {
			return err
		}
		p, err := e.vaultPolicy(v.log)
		if err != nil {
			return err
		}
		if p == nil {
			return nil
		}
		if !p.AdminAccess {
			return nil
		}
		own := e.ownAccount()
		if r, _ := v.log.RoleAt(own, v.log.Head()); r != logs.RoleAdmin {
			return nil
		}
		o, _ := e.org(*v.log.Owner().Org) // synced by vaultPolicy
		var shares []Share
		for _, m := range o.Members() {
			id := m.Ref.Account
			if !adminRole(m.RoleAt(o.Head().Seq)) {
				continue
			}
			if r, _ := v.log.RoleAt(id, v.log.Head()); r != logs.RoleNone {
				continue
			}
			shares = append(shares, Share{Account: id, Role: logs.RoleAdmin})
			granted = append(granted, id)
		}
		return e.grantContacts(ctx, w, d, vault, shares)
	})
	return granted, err
}

// AccountLog returns the validated account log of the own account or, fetched and validated against its pin (PN-1,
// PN-3), of another account the server lets this account read (AV-1: devices and storage classes of members).
func (e *Engine) AccountLog(ctx context.Context, account ID) (*logs.AccountLog, error) {
	if account == e.ownAccount() {
		return e.cfg.Account.Log(), nil
	}
	var out *logs.AccountLog
	err := e.run(ctx, func(*ClientState) error {
		l, err := e.peer(account)
		out = l
		return err
	})
	return out, err
}

// HeldPolicy returns the policy that governs a vault from the copies this engine validated in earlier operations,
// without a network request (the CLI syncs every vault first): nil for an account-owned vault; for an org-owned vault
// the org's policy after the checks of VaultPolicy. A vault whose log this engine has not validated is ErrNotFound
// (fail closed: no restriction is assumed for a vault the engine knows nothing about).
func (e *Engine) HeldPolicy(vault ID) (*logs.Policy, error) {
	v := e.vault(vault).log
	if v.Len() == 0 {
		return nil, ErrNotFound
	}
	ref := v.Owner().Org
	if ref == nil {
		return nil, nil
	}
	o := e.orgs[ref.Org] // held: replaying the vault log synced its org (VL-1)
	p := o.Policy()
	if err := e.policyAllows(ref.Org, p); err != nil {
		return nil, err
	}
	return p, nil
}
