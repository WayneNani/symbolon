package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// ErrProposalChanged: the relay serves another proposal under the id the user approved than the one shown before
// (a server that swaps the change between display and signing, 13 QU-4). Nothing was signed.
var ErrProposalChanged = errors.New("the relay serves another proposal under this id than the one shown; nothing was signed")

// RelayGuard is the transport of an engine with a check of the proposals the relay lists. The engine fetches the
// relay listing again before it signs an approval (Engine.Approve); without the check a server could serve another
// change under the id the user approved. Record collects the payloads of the listings an operation makes (what the
// user is shown), Expect runs an operation that fails with ErrProposalChanged if a listing serves another payload
// for one of the expected ids. A guard is used by one goroutine at a time (the callers serialise their sessions).
type RelayGuard struct {
	sync.Transport
	record map[logs.ID][]byte
	expect map[logs.ID][]byte
}

// ListOrgProposals lists the relayed proposals and records or checks them.
func (g *RelayGuard) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	list, err := g.Transport.ListOrgProposals(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if g.record != nil {
			g.record[r.ID] = slices.Clone(r.Payload)
		}
		want, ok := g.expect[r.ID]
		if !ok {
			continue
		}
		if !bytes.Equal(r.Payload, want) {
			return nil, ErrProposalChanged
		}
	}
	return list, nil
}

// Record runs fn and returns the payloads of the proposals the relay listed meanwhile, by id.
func (g *RelayGuard) Record(fn func() error) (map[logs.ID][]byte, error) {
	g.record = map[logs.ID][]byte{}
	err := fn()
	shown := g.record
	g.record = nil
	return shown, err
}

// Expect runs fn while every relay listing must serve exactly these payloads for their ids.
func (g *RelayGuard) Expect(shown map[logs.ID][]byte, fn func() error) error {
	g.expect = shown
	err := fn()
	g.expect = nil
	return err
}
