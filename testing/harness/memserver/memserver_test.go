package memserver_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

func is(t *testing.T, name string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", name, err, want)
	}
}

// TestRules checks the server-side rules of server/ that memserver mirrors.
func TestRules(t *testing.T) {
	ctx := context.Background()
	now := uint64(1000)
	s := memserver.New(func() uint64 { return now })
	a, b := logs.ID{1}, logs.ID{2}
	sa, sb := s.Session(a), s.Session(b)
	acct := logs.LogID{Kind: logs.KindAccount, ID: a}
	h0, h1 := logs.Hash{1}, logs.Hash{2}

	// Logs: own account only, one write per position, continuity.
	is(t, "foreign account", sb.AppendLog(ctx, acct, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), sync.ErrForbidden)
	is(t, "genesis with prev", sa.AppendLog(ctx, acct, sync.Append{Seq: 0, Prev: &h0, Hash: h0, Bytes: []byte{1}}), sync.ErrSequence)
	is(t, "genesis", sa.AppendLog(ctx, acct, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	is(t, "position taken", sa.AppendLog(ctx, acct, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{2}}), sync.ErrConflict)
	is(t, "a repeated request", sa.AppendLog(ctx, acct, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	is(t, "gap", sa.AppendLog(ctx, acct, sync.Append{Seq: 2, Prev: &h0, Hash: h1, Bytes: []byte{1}}), sync.ErrSequence)
	is(t, "wrong prev", sa.AppendLog(ctx, acct, sync.Append{Seq: 1, Prev: &h1, Hash: h1, Bytes: []byte{1}}), sync.ErrSequence)
	is(t, "too large", sa.AppendLog(ctx, acct, sync.Append{Seq: 1, Prev: &h0, Bytes: make([]byte, memserver.MaxEntry+1)}), sync.ErrTooLarge)
	is(t, "org log", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindOrg, ID: a}, sync.Append{Bytes: []byte{1}}), sync.ErrForbidden)
	if _, err := sb.GetLog(ctx, acct, 0); !errors.Is(err, sync.ErrNotFound) {
		t.Fatal("a stranger reads the account log", err)
	}
	got, err := sa.GetLog(ctx, acct, 0)
	if err != nil || len(got) != 1 {
		t.Fatal("own account log not readable", err)
	}

	// Vaults: roles for reads and writes.
	v := logs.ID{9}
	vl := logs.LogID{Kind: logs.KindVault, ID: v}
	is(t, "missing vault", sa.AppendLog(ctx, vl, sync.Append{Seq: 0, Bytes: []byte{1}}), sync.ErrNotFound)
	is(t, "create", sa.CreateVault(ctx, v), nil)
	is(t, "create twice", sb.CreateVault(ctx, v), sync.ErrConflict)
	is(t, "non-admin append", sb.AppendLog(ctx, vl, sync.Append{Seq: 0, Bytes: []byte{1}}), sync.ErrForbidden)
	_, err = sb.GetLog(ctx, vl, 0)
	is(t, "stranger read", err, sync.ErrForbidden)
	s.SetRole(v, b, memserver.RoleRead)
	is(t, "reader writes head", sb.PutHead(ctx, v, sync.HeadAppend{Seq: 0, Record: []byte{1}}), sync.ErrForbidden)
	s.SetRole(v, b, memserver.RoleWrite)
	is(t, "writer head", sb.PutHead(ctx, v, sync.HeadAppend{Seq: 0, Hash: h0, Record: []byte{1}}), nil)
	is(t, "head taken", sa.PutHead(ctx, v, sync.HeadAppend{Seq: 0, Hash: h0, Record: []byte{1}}), sync.ErrConflict)
	is(t, "head prev", sa.PutHead(ctx, v, sync.HeadAppend{Seq: 1, Prev: &h1, Record: []byte{1}}), sync.ErrSequence)
	is(t, "head size", sa.PutHead(ctx, v, sync.HeadAppend{Seq: 1, Prev: &h0, Record: make([]byte, memserver.MaxHead+1)}), sync.ErrTooLarge)
	item := logs.ID{7}
	is(t, "rev without predecessor", sb.PutBlobs(ctx, v, sync.BlobData{Item: item, Rev: 1, Bytes: []byte{1}}), sync.ErrSequence)
	is(t, "rev 0", sb.PutBlobs(ctx, v, sync.BlobData{Item: item, Bytes: []byte{1}}), nil)
	// Blobs are stored by content (04 SY-6): other bytes at the same revision are a second candidate, the same
	// bytes again a conflict; a revision needs any candidate of its predecessor.
	is(t, "same bytes", sb.PutBlobs(ctx, v, sync.BlobData{Item: item, Bytes: []byte{1}}), sync.ErrConflict)
	is(t, "race loser", sa.PutBlobs(ctx, v, sync.BlobData{Item: item, Bytes: []byte{2}}), nil)
	is(t, "rev 1", sb.PutBlobs(ctx, v, sync.BlobData{Item: item, Rev: 1, Bytes: []byte{3}}), nil)
	h := func(b byte) sync.Hash { return sync.Hash(crypto.Hash([]byte{b})) }
	blobs, err := sb.GetBlobs(ctx, v, []sync.BlobRef{{Item: item, Hash: h(2)}, {Item: item, Rev: 5, Hash: h(1)},
		{Item: item, Hash: h(3)}, {Item: item}})
	if err != nil || len(blobs) != 1 || blobs[0].Bytes[0] != 2 {
		t.Fatal("blobs", blobs, err)
	}
	if b, ok := s.Blob(v, sync.BlobRef{Item: item}); !ok || b[0] != 1 {
		t.Fatal("oldest candidate", b, ok)
	}
	if b, ok := s.Blob(v, sync.BlobRef{Item: item, Hash: h(2)}); !ok || b[0] != 2 {
		t.Fatal("candidate by hash", b, ok)
	}
	if _, ok := s.Blob(v, sync.BlobRef{Item: item, Rev: 1, Hash: h(1)}); ok {
		t.Fatal("candidate under another hash")
	}
	s.SetRole(v, b, "")
	_, err = sb.GetHeads(ctx, v, 0)
	is(t, "removed member", err, sync.ErrForbidden)

	// Envelopes and the read view as of an earlier write.
	w := s.Writes()
	c, err := sa.PutEnvelope(ctx, sync.Envelope{ID: logs.ID{3}, Recipient: []byte("r"), Payload: []byte{1}})
	if err != nil || c != 1 {
		t.Fatal(c, err)
	}
	_, err = sa.PutEnvelope(ctx, sync.Envelope{ID: logs.ID{3}, Recipient: []byte("r"), Payload: []byte{1}})
	is(t, "envelope id", err, sync.ErrConflict)
	_, err = sa.PutEnvelope(ctx, sync.Envelope{ID: logs.ID{4}, Payload: []byte{1}})
	is(t, "empty recipient", err, sync.ErrInvalid)
	if e, _ := sa.AsOf(w).GetEnvelopes(ctx, []byte("r"), 0); len(e) != 0 {
		t.Fatal("AsOf shows a later envelope")
	}
	if e, _ := sa.GetEnvelopes(ctx, []byte("r"), 0); len(e) != 1 {
		t.Fatal("envelope missing")
	}

	// Pairing: only while a device of the account holds the pairing window open (05 PR-11), one request per id, at
	// most 8 per window, response once, poll token, expiry.
	_, err = sb.CreatePairing(ctx, logs.ID{0x50, 0}, a, []byte{1})
	is(t, "pairing without a window", err, sync.ErrForbidden)
	is(t, "open window", sa.OpenPairingWindow(ctx), nil)
	for i := range memserver.MaxOpenPairing {
		_, err := sb.CreatePairing(ctx, logs.ID{0x50, byte(i)}, a, []byte{1})
		is(t, "pairing", err, nil)
	}
	_, err = sb.CreatePairing(ctx, logs.ID{0x60}, a, []byte{1})
	is(t, "ninth pairing", err, sync.ErrRateLimited)
	_, err = sb.CreatePairing(ctx, logs.ID{0x50, 0}, b, []byte{1})
	is(t, "pairing id taken", err, sync.ErrConflict)
	_, err = sb.GetPairingRequest(ctx, logs.ID{0x50, 0})
	is(t, "other account reads request", err, sync.ErrNotFound)
	is(t, "window renewed", sa.OpenPairingWindow(ctx), nil) // the 8 of the last window no longer count
	_, err = sb.CreatePairing(ctx, logs.ID{0x60}, a, []byte{1})
	is(t, "pairing in a new window", err, nil)
	pid := logs.ID{0x70}
	now += memserver.RendezvousTTL // the open pairings and the window expire
	_, err = sb.CreatePairing(ctx, pid, a, []byte("U"))
	is(t, "pairing after the window", err, sync.ErrForbidden)
	is(t, "open window", sa.OpenPairingWindow(ctx), nil)
	poll, err := sb.CreatePairing(ctx, pid, a, []byte("U"))
	is(t, "pairing after expiry", err, nil)
	if r, err := sa.GetPairingRequest(ctx, pid); err != nil || !bytes.Equal(r, []byte("U")) {
		t.Fatal(r, err)
	}
	if ready, _, err := sb.TakePairingResponse(ctx, pid, poll); ready || err != nil {
		t.Fatal("ready before completion", err)
	}
	is(t, "complete", sa.CompletePairing(ctx, pid, []byte("R")), nil)
	is(t, "complete twice", sa.CompletePairing(ctx, pid, []byte("R")), sync.ErrNotFound)
	_, err = sb.CreatePairing(ctx, logs.ID{0x71}, a, []byte{1})
	is(t, "a completed pairing closes the window", err, sync.ErrForbidden)
	_, _, err = sb.TakePairingResponse(ctx, pid, make([]byte, 32))
	is(t, "wrong poll token", err, sync.ErrNotFound)
	if ready, r, err := sb.TakePairingResponse(ctx, pid, poll); !ready || err != nil || !bytes.Equal(r, []byte("R")) {
		t.Fatal(ready, r, err)
	}
	_, _, err = sb.TakePairingResponse(ctx, pid, poll)
	is(t, "taken session", err, sync.ErrNotFound)

	// Recovery: 10 fetches per account and hour.
	s.SetHandle(a, "alice")
	for range memserver.RecoveryLimit {
		_, err := sb.FetchRecovery(ctx, "alice")
		is(t, "recovery", err, nil)
	}
	_, err = sb.FetchRecovery(ctx, "alice")
	is(t, "recovery limit", err, sync.ErrRateLimited)
	now += memserver.RecoveryWindow
	_, err = sb.FetchRecovery(ctx, "alice")
	is(t, "recovery after the window", err, nil)
	_, err = sb.FetchRecovery(ctx, "bob")
	is(t, "unknown handle", err, sync.ErrNotFound)
}
