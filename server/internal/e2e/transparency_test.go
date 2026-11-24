package e2e_test

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/witness"
)

// e2eWitness is the witness every end-to-end server allows (SYMBOLON_WITNESSES).
var e2eWitness = crypto.GenerateAuthorityKeys()

// TestTransparencyEndToEnd (spec/20): a witness polls the real server over TLS and co-signs, a device scans the
// tree, requires the witness and verifies its own log; after more account-log entries the witness verifies the
// consistency proof and the device's own entries become witnessed again.
func TestTransparencyEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	dA, out, err := account.Create(opts("laptop"))
	ok(t, err)
	sA, err := w.cl.CreateAccount(ctx, w.invite(), "alice", out.Account[0], keys(t, dA))
	ok(t, err)
	a := w.device(dA, sA, sync.JoinedGenesis, sync.StatusConfirmed)
	ok(t, a.e.Publish(ctx, out))
	e, err := sync.Open(sync.Config{Transport: sA, Store: sync.NewMemStore(), StateKey: make([]byte, 32), Account: dA,
		Holder: dA.Authority(), Server: w.url, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return uint64(time.Now().Unix()) }, Transparency: sA})
	ok(t, err)
	ok(t, e.SetWitnesses([]crypto.Kid{e2eWitness.Kid()}, 1))

	dir := t.TempDir()
	ok(t, os.WriteFile(filepath.Join(dir, witness.KeyFile), e2eWitness.Seed(), 0o600))
	wi := &witness.Witness{Dir: dir, Keys: e2eWitness, State: tlog.NewWitnessState(w.url), Server: w.cl.Anonymous(),
		Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	poll := func() {
		t.Helper()
		stored, err := wi.Poll(ctx)
		ok(t, err)
		if !stored {
			t.Fatal("co-signature not stored")
		}
	}
	poll()
	st, err := e.SyncTransparency(ctx)
	ok(t, err)
	if st.Size != 1 || st.Witnessed != 1 {
		t.Fatalf("status %+v", st)
	}
	ok(t, e.CheckOwn())

	_, rc, err := dA.AddRecoveryCodes()
	ok(t, err)
	ok(t, a.e.Publish(ctx, rc))
	st, err = e.SyncTransparency(ctx)
	ok(t, err)
	if st.Size != dA.Log().Len() || st.Witnessed != 1 {
		t.Fatalf("status after new entries %+v", st)
	}
	if e.CheckOwn() == nil {
		t.Fatal("unwitnessed entries passed the recovery check")
	}
	poll()
	st, err = e.SyncTransparency(ctx)
	ok(t, err)
	if st.Witnessed != st.Size {
		t.Fatalf("witnessed %d of %d", st.Witnessed, st.Size)
	}
	ok(t, e.CheckOwn())
	_, saved, err := witness.Load(dir)
	ok(t, err)
	if saved.Size != st.Size {
		t.Fatalf("witness state %d", saved.Size)
	}
}
