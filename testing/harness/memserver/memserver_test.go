package memserver_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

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
	is(t, "position taken", sa.AppendLog(ctx, acct, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), sync.ErrConflict)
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
	is(t, "rev without predecessor", sb.PutBlob(ctx, v, sync.BlobData{Item: item, Rev: 1, Bytes: []byte{1}}), sync.ErrSequence)
	is(t, "rev 0", sb.PutBlob(ctx, v, sync.BlobData{Item: item, Bytes: []byte{1}}), nil)
	is(t, "rev taken", sb.PutBlob(ctx, v, sync.BlobData{Item: item, Bytes: []byte{2}}), sync.ErrConflict)
	blobs, err := sb.GetBlobs(ctx, v, []sync.BlobRef{{Item: item}, {Item: item, Rev: 5}})
	if err != nil || len(blobs) != 1 {
		t.Fatal("blobs", blobs, err)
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

	// Pairing: one request per id, at most 8 open per account, response once, poll token, expiry.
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
	pid := logs.ID{0x70}
	now += memserver.RendezvousTTL // the open pairings expire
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
