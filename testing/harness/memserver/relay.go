package memserver

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Proposal relay of server/ (13 QR-2, migration 00014).
const (
	MaxOpenProposals  = 32
	MaxProposalSize   = logs.MaxEntrySize
	MaxApprovalSize   = logs.MaxApprovalSize
	ProposalGrace     = 24 * 3600      // kept one day after the proposer's expiry
	MaxProposalExpiry = 30 * 24 * 3600 // an expiry hint is capped at 30 days from now
)

type relayed struct {
	id        logs.ID
	payload   []byte
	expires   uint64
	approvals map[logs.ID][]byte
}

// live returns the proposals of an org that are not past their expiry and grace.
func (o *org) live(now uint64) []*relayed {
	var out []*relayed
	for _, p := range o.proposals {
		if p.expires+ProposalGrace > now {
			out = append(out, p)
		}
	}
	return out
}

// PutOrgProposal implements sync.Transport: owners and admins; at most 32 live proposals per org.
func (c *Session) PutOrgProposal(_ context.Context, id, proposal logs.ID, payload []byte, expires uint64) error {
	defer c.lock()()
	o, err := c.orgAsAdmin(id)
	if err != nil {
		return err
	}
	if len(payload) > MaxProposalSize {
		return sync.ErrTooLarge
	}
	now := c.s.now()
	live := o.live(now)
	if slices.ContainsFunc(live, func(p *relayed) bool { return p.id == proposal }) {
		return sync.ErrConflict
	}
	if len(live) >= MaxOpenProposals {
		return sync.ErrRateLimited
	}
	expires = min(expires, now+MaxProposalExpiry)
	o.proposals = append(live, &relayed{id: proposal, payload: bytes.Clone(payload), expires: expires,
		approvals: map[logs.ID][]byte{}})
	c.s.write()
	return nil
}

// find returns a live proposal of an org the caller administers.
func (c *Session) find(id, proposal logs.ID) (*org, int, error) {
	o, err := c.orgAsAdmin(id)
	if err != nil {
		return nil, 0, err
	}
	live := o.live(c.s.now())
	o.proposals = live
	i := slices.IndexFunc(live, func(p *relayed) bool { return p.id == proposal })
	if i < 0 {
		return nil, 0, sync.ErrNotFound
	}
	return o, i, nil
}

// PutOrgApproval implements sync.Transport: owners and admins, one approval per account (replaced).
func (c *Session) PutOrgApproval(_ context.Context, id, proposal logs.ID, payload []byte) error {
	defer c.lock()()
	o, i, err := c.find(id, proposal)
	if err != nil {
		return err
	}
	if len(payload) > MaxApprovalSize {
		return sync.ErrTooLarge
	}
	o.proposals[i].approvals[c.account] = bytes.Clone(payload)
	c.s.write()
	return nil
}

// ListOrgProposals implements sync.Transport: the live proposals, oldest first, approvals sorted by account.
func (c *Session) ListOrgProposals(_ context.Context, id logs.ID) ([]sync.RelayedProposal, error) {
	defer c.lock()()
	o, err := c.orgAsAdmin(id)
	if err != nil {
		return nil, err
	}
	var out []sync.RelayedProposal
	for _, p := range o.live(c.s.now()) {
		r := sync.RelayedProposal{ID: p.id, Payload: bytes.Clone(p.payload)}
		for a, b := range p.approvals {
			r.Approvals = append(r.Approvals, sync.RelayedApproval{Account: a, Payload: bytes.Clone(b)})
		}
		slices.SortFunc(r.Approvals, func(x, y sync.RelayedApproval) int { return bytes.Compare(x.Account[:], y.Account[:]) })
		out = append(out, r)
	}
	return out, nil
}

// DeleteOrgProposal implements sync.Transport: owners and admins.
func (c *Session) DeleteOrgProposal(_ context.Context, id, proposal logs.ID) error {
	defer c.lock()()
	o, i, err := c.find(id, proposal)
	if err != nil {
		return err
	}
	o.proposals = slices.Delete(o.proposals, i, i+1)
	c.s.write()
	return nil
}
