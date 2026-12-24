package e2e_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/witness"
	"github.com/WayneNani/symbolon/server/internal/admin"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// treeOrigin is the origin of a test server's checkpoints (CP-1).
func treeOrigin(t *testing.T, url string) string {
	t.Helper()
	o, err := tlog.Origin(url, 1)
	ok(t, err)
	return o
}

// TestTransparencyEndToEnd (spec/20 §3, §4): the operator confirms the first tree with symbolon-admin, the server signs it,
// symbolon-witness polls the real server over TLS and co-signs; a client gets the record with valid lines of the log key
// and of both keys of the witness, and again for a grown tree. Pushes: server/internal/translog.
func TestTransparencyEndToEnd(t *testing.T) {
	start := time.Now()
	var passed atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(passed.Load())) }
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var tl *translog.Log
	var wi *witness.Witness
	w := newWorldWith(t, func(st *store.Store, url string) *translog.Log {
		key, err := crypto.NewNoteSigner(treeOrigin(t, url), crypto.NoteEd25519, bytes.Repeat([]byte{7}, crypto.NoteSeedSize))
		ok(t, err)
		wi, err = witness.Init(t.TempDir(), url, "w.example/a", tlog.NewVerifierKey(key.Key()).String())
		ok(t, err)
		ws, err := translog.ParseWitnesses(strings.Join(wi.VerifierKeys(), " "))
		ok(t, err)
		tl = translog.New(translog.Config{Store: st, Origin: treeOrigin(t, url), Key: key, Witnesses: ws, Now: clock})
		return tl
	})
	wi.Server, wi.Now, wi.Log = w.cl.Anonymous(), clock, log
	dA, out, err := account.Create(opts("laptop"))
	ok(t, err)
	sA, err := w.cl.CreateAccount(w.ctx, w.invite(), "alice", out.Account[0], keys(t, dA))
	ok(t, err)
	a := w.device(dA, sA, sync.JoinedGenesis, sync.StatusConfirmed)
	ok(t, a.e.Publish(w.ctx, out))

	var printed bytes.Buffer
	ok(t, admin.Run(w.ctx, []string{"tlog", "resume"}, func(k string) string {
		return map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": w.db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"}[k]
	}, &printed))
	if !strings.Contains(printed.String(), "tree size: 1\n") {
		t.Fatalf("admin: %s", printed.String())
	}
	ctx, cancel := context.WithCancel(w.ctx)
	tick, done := make(chan time.Time), make(chan struct{})
	go func() {
		translog.NewSigner(tl, t.TempDir(), translog.MinPushInterval, nil, log).Run(ctx, tick)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	round := func() { tick <- start; tick <- start } // the second is taken once the round of the first is over

	cosigner, err := tlog.NewCosigner("w.example/a", wi.VerifierKeys())
	ok(t, err)
	witnessed := func(size uint64) {
		t.Helper()
		if stored, err := wi.Poll(w.ctx); err != nil || !stored {
			t.Fatalf("poll: %v %v", stored, err)
		}
		h, err := w.cl.Anonymous().GetTreeHead(w.ctx, treeOrigin(t, w.url))
		ok(t, err)
		if h.Size != size || len(h.Records) != 1 || h.Records[0].Name != "w.example/a" {
			t.Fatalf("head %+v", h)
		}
		n, err := tlog.ParseNote(h.Records[0].Note, treeOrigin(t, w.url))
		ok(t, err)
		key, err := tlog.ParseVerifierKey(h.LogKey)
		ok(t, err)
		signed, err := n.CheckLog(key)
		ok(t, err)
		at, err := n.Cosigned(cosigner, uint64(clock().Unix()))
		ok(t, err)
		if !signed || n.Size != size || n.Root != h.Root || at != uint64(clock().Unix()) {
			t.Fatalf("record %s", h.Records[0].Note)
		}
	}
	round()
	witnessed(1)
	_, rc, err := dA.AddRecoveryCodes()
	ok(t, err)
	ok(t, a.e.Publish(w.ctx, rc))
	round()
	h, err := w.cl.Anonymous().GetTreeHead(w.ctx, treeOrigin(t, w.url))
	ok(t, err)
	passed.Store(int64(translog.SignInterval))
	round()
	witnessed(h.Size)
	if h.Size < 2 {
		t.Fatalf("size %d", h.Size)
	}
}
