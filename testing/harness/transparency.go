package harness

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Transparency log (spec/20): the harness client forwards the three calls of sync.TransparencyTransport to the
// selected store view (routes: Rollback, Fork, RouteTree) and applies Head mutations to served heads and Edit
// mutations to served leaves (Payload.Bytes).

var _ sync.TransparencyTransport = (*client)(nil)

func (c *client) tree(op Op) (Call, sync.TransparencyTransport) {
	call, t := c.begin(op, "", logs.ID{})
	return call, t.(sync.TransparencyTransport)
}

// GetTreeHead implements sync.TransparencyTransport.
func (c *client) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	call, t := c.tree(OpGetTreeHead)
	h, err := t.GetTreeHead(ctx, origin)
	if err != nil {
		return h, err
	}
	c.s.mu.Lock()
	muts := append([]Mutation(nil), c.s.muts...)
	c.s.mu.Unlock()
	for _, m := range muts {
		if m.Head != nil && m.Sel.match(call) {
			m.Head(call, &h)
		}
	}
	return h, nil
}

// GetTreeLeaves implements sync.TransparencyTransport.
func (c *client) GetTreeLeaves(ctx context.Context, start, end uint64) ([][]byte, error) {
	call, t := c.tree(OpGetTreeLeaves)
	out, err := t.GetTreeLeaves(ctx, start, end)
	return c.bytesOut(call, out, err)
}

// GetConsistencyProof implements sync.TransparencyTransport.
func (c *client) GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	_, t := c.tree(OpGetConsistencyProof)
	return t.GetConsistencyProof(ctx, from, to)
}

// EditHead rewrites the selected served tree heads (a forged root or size, added or removed co-signatures).
func EditHead(sel Sel, fn func(h *tlog.Served)) Mutation {
	return Mutation{Name: "EditHead", Sel: sel, Head: func(_ Call, h *tlog.Served) { fn(h) }}
}

// RouteTree serves the transparency calls of the selected clients from another store (a separate tree for them:
// a split view), leaving every other call on the honest backend.
func RouteTree(clients []string, branch *memserver.Server) []Mutation {
	var out []Mutation
	for _, op := range []Op{OpGetTreeHead, OpGetTreeLeaves, OpGetConsistencyProof} {
		out = append(out, Mutation{Name: "RouteTree", Sel: Sel{Clients: clients, Op: op},
			Route: func(_ Call, account logs.ID) sync.Transport { return branch.Session(account) }})
	}
	return out
}
