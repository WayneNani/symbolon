package api_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// testWitness is the witness every test server allows (SYMBOLON_WITNESSES).
var testWitness = crypto.GenerateAuthorityKeys()

// cosign returns a co-signature by k of the tree head of size and root at the test origin.
func cosign(k *crypto.AuthorityKeys, size uint64, root []byte, time uint64) *symbolonv1.Cosignature {
	var r tlog.Hash
	copy(r[:], root)
	c := tlog.Cosign(k, tlog.NewHead(origin, size, r), time)
	return &symbolonv1.Cosignature{Size: size, Root: root, Cosig: c.Encode()}
}

func transparencyCalls(e *env) map[string]call {
	return map[string]call{
		"GetTreeHead": {"symbolon.v1.TransparencyService.GetTreeHead", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))
			return err
		}},
		"GetConsistencyProof from 1 to 1": {"symbolon.v1.TransparencyService.GetConsistencyProof", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetConsistencyProof(ctx, req(&symbolonv1.GetConsistencyProofRequest{From: 1, To: 1}))
			return err
		}},
		"AddCosignature of an allowed witness": {"symbolon.v1.TransparencyService.AddCosignature", func(ctx context.Context, p *client) error {
			h := must(e.anonymous().tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg
			_, err := p.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{
				Cosignature: cosign(testWitness, h.GetSize(), h.GetRoot(), 1)}))
			return err
		}},
		"GetTreeLeaves 0 to 1": {"symbolon.v1.TransparencyService.GetTreeLeaves", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 1}))
			return err
		}},
	}
}

// TestTransparency: the tree grows with account-log entries and its root and proofs verify with core/tlog
// (TL-11, TL-12); co-signatures are kept only when TL-14 holds; leaves need a session and stay within the tree
// (TL-13).
func TestTransparency(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	anon := e.anonymous()
	alice := e.signUp("alice")
	e.signUp("bob")
	h := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg
	if h.GetSize() != 2 || len(h.GetCosignatures()) != 0 {
		t.Fatalf("head %+v", h)
	}
	leaves := must(alice.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 2}))).Msg.GetLeaves()
	var hs []tlog.Hash
	for _, b := range leaves {
		l, err := tlog.DecodeLeaf(b)
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, l.Hash())
	}
	root := tlog.Root(hs)
	if string(root[:]) != string(h.GetRoot()) {
		t.Fatal("leaves do not produce the root")
	}
	// Proofs into a larger tree verify.
	e.signUp("carol")
	h3 := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg
	p := must(anon.tlog.GetConsistencyProof(ctx, req(&symbolonv1.GetConsistencyProofRequest{From: 2, To: 3}))).Msg
	var proof []tlog.Hash
	for _, b := range p.GetProof() {
		var x tlog.Hash
		copy(x[:], b)
		proof = append(proof, x)
	}
	var r3 tlog.Hash
	copy(r3[:], h3.GetRoot())
	if err := tlog.VerifyConsistency(2, 3, root, r3, proof); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*symbolonv1.GetConsistencyProofRequest{
		"beyond the tree": {From: 1, To: 4},
		"from after to":   {From: 3, To: 2},
		"from zero":       {From: 0, To: 2},
	} {
		_, err := anon.tlog.GetConsistencyProof(ctx, req(r))
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	for name, r := range map[string]*symbolonv1.GetTreeLeavesRequest{
		"beyond the tree": {Start: 0, End: 4},
		"start after end": {Start: 2, End: 1},
		"too many":        {Start: 0, End: tlog.LeavesPage + 1},
	} {
		_, err := alice.tlog.GetTreeLeaves(ctx, req(r))
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	_, err := anon.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 1}))
	expect(t, "leaves without a session", err, connect.CodeUnauthenticated)
	_, err = anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: "https://other.example.org"}))
	expect(t, "another origin", err, connect.CodeInvalidArgument)

	// Co-signatures (TL-14).
	other := crypto.GenerateAuthorityKeys()
	good := cosign(testWitness, 3, h3.GetRoot(), 10)
	bad := map[string]*symbolonv1.Cosignature{
		"another witness": cosign(other, 3, h3.GetRoot(), 10),
		"another root":    cosign(testWitness, 3, h.GetRoot(), 10),
		"beyond the tree": cosign(testWitness, 4, h3.GetRoot(), 10),
		"not a cosig":     {Size: 3, Root: h3.GetRoot(), Cosig: []byte{1}},
		"other signature": {Size: 3, Root: h3.GetRoot(), Cosig: cosign(testWitness, 2, h.GetRoot(), 10).GetCosig()},
	}
	for name, c := range bad {
		_, err := anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{Cosignature: c}))
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	if !must(anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{Cosignature: good}))).Msg.GetStored() {
		t.Fatal("not stored")
	}
	if must(anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{Cosignature: good}))).Msg.GetStored() {
		t.Fatal("stored twice")
	}
	cs := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg.GetCosignatures()
	if len(cs) != 1 || cs[0].GetSize() != 3 {
		t.Fatalf("co-signatures %+v", cs)
	}
	// A stored co-signature of a witness the operator no longer lists is not relayed.
	if _, err := e.st.PutTreeCosignature(ctx, store.Cosignature{Kid: randBytes(32), Size: 3, Root: h3.GetRoot(),
		Cosig: []byte{1}}, 1); err != nil {
		t.Fatal(err)
	}
	if n := len(must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg.GetCosignatures()); n != 1 {
		t.Fatalf("%d co-signatures relayed", n)
	}
}

// TestTransparencyStorageFailures: every database step of the transparency calls that fails ends the request with
// Internal and returns nothing; a frontier that does not match the tree size too.
func TestTransparencyStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	anon := e.anonymous()
	h := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg
	var tick uint64
	calls := map[string]func() error{
		"head": func() error {
			_, err := anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))
			return err
		},
		"proof": func() error {
			_, err := anon.tlog.GetConsistencyProof(ctx, req(&symbolonv1.GetConsistencyProofRequest{From: 1, To: 1}))
			return err
		},
		"cosign": func() error {
			tick++ // every co-signature is newer than the last
			_, err := anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{
				Cosignature: cosign(testWitness, h.GetSize(), h.GetRoot(), tick)}))
			return err
		},
		"leaves": func() error {
			_, err := alice.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 1}))
			return err
		},
	}
	// The leaf hashes of proofs and co-signature checks are read only for leaves the server's tree cache lacks: the
	// tree grows before their failure.
	for _, tc := range []struct {
		table, role string
		calls       []string
		grow        bool
	}{
		{"tlog_tree", "app_owner", []string{"head", "proof", "cosign", "leaves"}, false},
		{"tlog_cosignatures", "app_owner", []string{"head", "cosign"}, false},
		{"tlog_leaves", "app_owner", []string{"proof", "cosign"}, true},
		{"tlog_leaves", "app_rw", []string{"leaves"}, false},
	} {
		for _, name := range tc.calls {
			if err := calls[name](); err != nil {
				t.Fatalf("%s before the failure: %v", name, err)
			}
			if tc.grow {
				e.signUp("grow-" + name)
			}
			restore := e.sabotage(tc.table, tc.role)
			expect(t, tc.table+" "+name, calls[name](), connect.CodeInternal)
			restore()
		}
	}
	// A frontier that does not match the size (a corrupt tree).
	e.exec("update app.tlog_tree set frontier = '{}'")
	expect(t, "corrupt frontier", calls["head"](), connect.CodeInternal)
}

// TestRule_TL15_CosigAhead: the server refuses a co-signature whose time lies more than 600 seconds after its clock
// as invalid input, also at 2^63 and above (no overflow into a negative time and no internal error), and keeps one
// exactly 600 seconds ahead; an earlier one of the same size does not replace it.
func TestRule_TL15_CosigAhead(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	anon := e.anonymous()
	e.signUp("alice")
	now := time.Now()
	e.now = func() time.Time { return now }
	clock := uint64(now.Unix())
	h := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg
	for name, at := range map[string]uint64{
		"601 seconds ahead": clock + tlog.MaxAhead + 1,
		"a year ahead":      clock + 365*86400,
		"2^63":              1 << 63,
		"the largest time":  ^uint64(0),
	} {
		_, err := anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{
			Cosignature: cosign(testWitness, h.GetSize(), h.GetRoot(), at)}))
		expect(t, name, err, connect.CodeInvalidArgument)
	}
	if n := len(must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: origin}))).Msg.GetCosignatures()); n != 0 {
		t.Fatalf("%d co-signatures kept", n)
	}
	for _, tc := range []struct {
		at     uint64
		stored bool
	}{{clock + tlog.MaxAhead, true}, {clock, false}} {
		res := must(anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{
			Cosignature: cosign(testWitness, h.GetSize(), h.GetRoot(), tc.at)})))
		if res.Msg.GetStored() != tc.stored {
			t.Fatalf("time %d: stored %v", tc.at, res.Msg.GetStored())
		}
	}
}
