package sync_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestPeerLogTransportFailure: a transport failure while fetching a signer's account log stays fail closed (the
// replay refuses the entry as an unauthorised signer, SR-2) but names the failed fetch first (sync.ErrPeerLog with
// the transport's error); a direct fetch reports it once.
func TestPeerLogTransportFailure(t *testing.T) {
	f := newFam(t)
	a := f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	b.mustRead(t, v, 1)
	a.grant(t, v, logs.RoleRead, c) // a new entry signed by alice that bob has not validated yet
	s := b.withSpy()
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.Kind == logs.KindAccount && id.ID == acct(a) {
			return errBoom
		}
		return nil
	}
	err := b.e.SyncVaultLog(f.w.ctx, v)
	want(t, err, sync.ErrPeerLog, logs.ErrUnauthorised, errBoom)
	if msg := err.Error(); !strings.HasPrefix(msg, string(sync.ErrPeerLog)) || !strings.Contains(msg, "boom") ||
		!strings.Contains(msg, "SR-2") {
		t.Fatalf("message %q", msg)
	}
	_, err = b.e.Contact(f.w.ctx, acct(a))
	want(t, err, sync.ErrPeerLog, errBoom)
	if n := strings.Count(err.Error(), string(sync.ErrPeerLog)); n != 1 {
		t.Fatalf("direct fetch: %q", err)
	}
	// Bytes that do not decode are a malformed log, not a failed fetch.
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindAccount && id.ID == acct(a) {
			return [][]byte{{0xff}}
		}
		return out
	}})
	err = b.e.SyncVaultLog(f.w.ctx, v)
	want(t, err, logs.ErrMalformed)
	if errors.Is(err, sync.ErrPeerLog) {
		t.Fatalf("malformed log reported as a failed fetch: %v", err)
	}
	b.withRewriter(&rewriter{})
	ok(t, b.e.SyncVaultLog(f.w.ctx, v))
}
