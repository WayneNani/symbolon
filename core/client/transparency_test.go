package client_test

import (
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// TestTransparency: the TransparencyService calls against the honest fake (spec/20 TL-12, TL-13), the witness's
// upload on the anonymous transport, and responses that break the shape.
func TestTransparency(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	anon := c.Anonymous()
	h, err := anon.GetTreeHead(ctx)
	ok(t, err)
	if h.Size != 1 {
		t.Fatalf("head %+v", h)
	}
	leaves, err := a.s.GetTreeLeaves(ctx, 0, h.Size)
	ok(t, err)
	if len(leaves) != 1 || tlog.Root(hashesOf(t, leaves)) != h.Root {
		t.Fatal("leaves do not produce the root")
	}
	_, err = anon.GetTreeLeaves(ctx, 0, 1)
	is(t, "leaves without a session", err, client.ErrUnauthenticated)
	_, err = a.s.GetTreeLeaves(ctx, 0, 5)
	is(t, "beyond the tree", err, sync.ErrInvalid)
	p, err := anon.GetConsistencyProof(ctx, 1, 1)
	ok(t, err)
	if len(p) != 0 {
		t.Fatal("proof between equal sizes")
	}
	_, err = anon.GetConsistencyProof(ctx, 1, 9)
	is(t, "beyond the tree", err, sync.ErrInvalid)
	// A witness co-signs on the anonymous transport.
	k := crypto.GenerateAuthorityKeys()
	f.mem.SetTransparency(f.origin, k.Kid())
	cs := tlog.Cosign(k, tlog.NewHead(f.origin, h.Size, h.Root), 7)
	stored, err := anon.AddCosignature(ctx, tlog.ServedCosig{Size: h.Size, Root: h.Root, Cosig: cs.Encode()})
	ok(t, err)
	if !stored {
		t.Fatal("not stored")
	}
	_, err = anon.AddCosignature(ctx, tlog.ServedCosig{Size: h.Size, Root: tlog.Hash{1}, Cosig: cs.Encode()})
	is(t, "other root", err, sync.ErrInvalid)
	h, err = anon.GetTreeHead(ctx)
	ok(t, err)
	if len(h.Cosigs) != 1 {
		t.Fatalf("co-signatures %+v", h.Cosigs)
	}

	// Responses that break the shape are ErrProtocol; refusals keep their class.
	bad := []struct {
		proc string
		res  connect.AnyResponse
		call func() error
	}{
		{"/symbolon.v1.TransparencyService/GetTreeHead", connect.NewResponse(&symbolonv1.GetTreeHeadResponse{Root: []byte{1}}),
			func() error { _, err := anon.GetTreeHead(ctx); return err }},
		{"/symbolon.v1.TransparencyService/GetTreeHead", connect.NewResponse(&symbolonv1.GetTreeHeadResponse{
			Root: make([]byte, 32), Cosignatures: make([]*symbolonv1.Cosignature, tlog.MaxWitnesses+1)}),
			func() error { _, err := anon.GetTreeHead(ctx); return err }},
		{"/symbolon.v1.TransparencyService/GetTreeHead", connect.NewResponse(&symbolonv1.GetTreeHeadResponse{
			Root: make([]byte, 32), Cosignatures: []*symbolonv1.Cosignature{{Root: []byte{1}}}}),
			func() error { _, err := anon.GetTreeHead(ctx); return err }},
		{"/symbolon.v1.TransparencyService/GetTreeHead", connect.NewResponse(&symbolonv1.GetTreeHeadResponse{
			Root: make([]byte, 32), Cosignatures: []*symbolonv1.Cosignature{{Root: make([]byte, 32),
				Cosig: make([]byte, tlog.MaxCosig+1)}}}),
			func() error { _, err := anon.GetTreeHead(ctx); return err }},
		{"/symbolon.v1.TransparencyService/GetTreeLeaves", connect.NewResponse(&symbolonv1.GetTreeLeavesResponse{
			Leaves: [][]byte{{1}, {2}}}),
			func() error { _, err := a.s.GetTreeLeaves(ctx, 0, 1); return err }},
		{"/symbolon.v1.TransparencyService/GetTreeLeaves", connect.NewResponse(&symbolonv1.GetTreeLeavesResponse{
			Leaves: [][]byte{make([]byte, tlog.MaxLeaf+1)}}),
			func() error { _, err := a.s.GetTreeLeaves(ctx, 0, 1); return err }},
		{"/symbolon.v1.TransparencyService/GetConsistencyProof", connect.NewResponse(&symbolonv1.GetConsistencyProofResponse{
			Proof: make([][]byte, tlog.MaxProof+1)}),
			func() error { _, err := anon.GetConsistencyProof(ctx, 1, 1); return err }},
		{"/symbolon.v1.TransparencyService/GetConsistencyProof", connect.NewResponse(&symbolonv1.GetConsistencyProofResponse{
			Proof: [][]byte{{1}}}),
			func() error { _, err := anon.GetConsistencyProof(ctx, 1, 1); return err }},
	}
	for i, b := range bad {
		res := b.res
		f.hook(b.proc, func(connect.AnyRequest) (connect.AnyResponse, error) { return res, nil })
		is(t, "malformed response", b.call(), client.ErrProtocol)
		f.hook(b.proc, nil)
		_ = i
	}
	for _, proc := range []string{"GetTreeHead", "GetTreeLeaves", "GetConsistencyProof", "AddCosignature"} {
		f.hook("/symbolon.v1.TransparencyService/"+proc, func(connect.AnyRequest) (connect.AnyResponse, error) {
			return nil, connect.NewError(connect.CodeUnavailable, nil)
		})
	}
	_, err = anon.GetTreeHead(ctx)
	is(t, "unavailable", err, client.ErrUnavailable)
	_, err = a.s.GetTreeLeaves(ctx, 0, 1)
	is(t, "unavailable", err, client.ErrUnavailable)
	_, err = anon.GetConsistencyProof(ctx, 1, 1)
	is(t, "unavailable", err, client.ErrUnavailable)
	_, err = anon.AddCosignature(ctx, tlog.ServedCosig{Size: 1, Cosig: []byte{1}})
	is(t, "unavailable", err, client.ErrUnavailable)
}

func hashesOf(t *testing.T, enc [][]byte) []tlog.Hash {
	t.Helper()
	out := make([]tlog.Hash, len(enc))
	for i, b := range enc {
		l, err := tlog.DecodeLeaf(b)
		ok(t, err)
		out[i] = l.Hash()
	}
	return out
}
