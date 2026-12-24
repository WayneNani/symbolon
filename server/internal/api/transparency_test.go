package api_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// tlogOrigin is the origin of the test server's checkpoints (CP-1).
const tlogOrigin = "vault.example.org/symbolon-tlog/1"

// The log key of every test server and the co-signer it lists (SYMBOLON_WITNESSES).
var (
	testLogKey  = must(crypto.NewNoteSigner(tlogOrigin, crypto.NoteEd25519, randBytes(crypto.NoteSeedSize)))
	testWitness = must(crypto.NewNoteSigner("w.example/a", crypto.NoteCosignEd25519, randBytes(crypto.NoteSeedSize)))
)

// testLog returns a log over the store as the server configures it.
func testLog(st *store.Store, now func() time.Time) *translog.Log {
	return translog.New(translog.Config{Store: st, Origin: tlogOrigin, Key: testLogKey, Now: now,
		Witnesses: must(translog.ParseWitnesses(tlog.NewVerifierKey(testWitness.Key()).String()))})
}

// record returns testWitness's record of the current tree.
func (e *env) record(at uint64) *symbolonv1.AddCosignatureRequest {
	e.t.Helper()
	h := must(e.anonymous().tlog.GetTreeHead(context.Background(), req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))).Msg
	c := tlog.Checkpoint{Origin: tlogOrigin, Size: h.GetSize(), Root: tlog.Hash(h.GetRoot())}
	n := tlog.Note{Checkpoint: c, Lines: []tlog.Line{must(tlog.Sign(testLogKey, c, 0)), must(tlog.Sign(testWitness, c, at))}}
	return &symbolonv1.AddCosignatureRequest{Record: &symbolonv1.CosignerRecord{Name: "w.example/a", Note: n.Encode()}}
}

func transparencyCalls(e *env) map[string]call {
	return map[string]call{
		"GetTreeHead": {"symbolon.v1.TransparencyService.GetTreeHead", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))
			return err
		}},
		"GetConsistencyProof from 1 to 1": {"symbolon.v1.TransparencyService.GetConsistencyProof", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetConsistencyProof(ctx, req(&symbolonv1.GetConsistencyProofRequest{From: 1, To: 1}))
			return err
		}},
		"AddCosignature of an allowed witness": {"symbolon.v1.TransparencyService.AddCosignature", func(ctx context.Context, p *client) error {
			_, err := p.tlog.AddCosignature(ctx, req(e.record(1)))
			return err
		}},
		"GetTreeLeaves 0 to 1": {"symbolon.v1.TransparencyService.GetTreeLeaves", func(ctx context.Context, p *client) error {
			_, err := p.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 1}))
			return err
		}},
	}
}

// TestTransparency: the tree grows with account-log entries and its root and proofs verify with core/tlog
// (TL-11, TL-12); a record goes through translog.Log (TL-14) and comes back; leaves need a session and stay within the tree
// (TL-13).
func TestTransparency(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	anon := e.anonymous()
	alice := e.signUp("alice")
	e.signUp("bob")
	h := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))).Msg
	if h.GetSize() != 2 || len(h.GetRecords()) != 0 || h.GetLogKey() != tlog.NewVerifierKey(testLogKey.Key()).String() {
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
	h3 := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))).Msg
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
	_, err = anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: "vault.example.org/symbolon-tlog/2"}))
	expect(t, "another origin", err, connect.CodeInvalidArgument)

	// Records (TL-14).
	good := e.record(10)
	for _, want := range []bool{true, false} {
		if stored := must(anon.tlog.AddCosignature(ctx, req(good))).Msg.GetStored(); stored != want {
			t.Fatalf("stored %v, want %v", stored, want)
		}
	}
	rs := must(anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))).Msg.GetRecords()
	if len(rs) != 1 || !proto.Equal(rs[0], good.GetRecord()) {
		t.Fatalf("records %+v", rs)
	}
	good.Record.Name = "w.example/b"
	_, err = anon.tlog.AddCosignature(ctx, req(good))
	expect(t, "another co-signer", err, connect.CodeInvalidArgument)
	_, err = anon.tlog.AddCosignature(ctx, req(&symbolonv1.AddCosignatureRequest{}))
	expect(t, "no record", err, connect.CodeInvalidArgument)
}

// TestTransparencyStorageFailures: every database step of the transparency calls that fails ends the request with
// Internal and returns nothing; a frontier that does not match the tree size too.
func TestTransparencyStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	anon := e.anonymous()
	add := e.record(1)
	calls := map[string]func() error{
		"head": func() error {
			_, err := anon.tlog.GetTreeHead(ctx, req(&symbolonv1.GetTreeHeadRequest{Origin: tlogOrigin}))
			return err
		},
		"proof": func() error {
			_, err := anon.tlog.GetConsistencyProof(ctx, req(&symbolonv1.GetConsistencyProofRequest{From: 1, To: 1}))
			return err
		},
		"cosign": func() error {
			_, err := anon.tlog.AddCosignature(ctx, req(add))
			return err
		},
		"leaves": func() error {
			_, err := alice.tlog.GetTreeLeaves(ctx, req(&symbolonv1.GetTreeLeavesRequest{Start: 0, End: 1}))
			return err
		},
	}
	// The leaf hashes of proofs and record checks are read only for leaves the server's tree cache lacks: the
	// tree grows before their failure.
	for _, tc := range []struct {
		table, role string
		calls       []string
		grow        bool
	}{
		{"tlog_tree", "app_owner", []string{"head", "proof", "cosign", "leaves"}, false},
		{"tlog_records", "app_owner", []string{"head", "cosign"}, false},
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
