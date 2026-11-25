package sync_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
)

const ownRPID = "passkey.example.org"

// TestRPIDPinned: the RP ID given for a new state is pinned (07 RI-2) and survives a restart; a stored state keeps
// its own; the default is stored as absent; an invalid one is refused.
func TestRPIDPinned(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	if x.e.RPID() != rpid.Default || x.e.State().RPID != "" {
		t.Fatalf("default RP ID: %q %q", x.e.RPID(), x.e.State().RPID)
	}
	// The default given explicitly is stored as absent.
	x.store, x.rpid = sync.NewMemStore(), rpid.Default
	x.reopen()
	ok(t, x.e.SetStatus(sync.StatusConfirmed))
	if x.e.State().RPID != "" {
		t.Fatalf("stored default %q", x.e.State().RPID)
	}
	// Another RP ID for a new state is pinned and stored.
	x.store, x.rpid = sync.NewMemStore(), ownRPID
	x.reopen()
	ok(t, x.e.SetStatus(sync.StatusConfirmed))
	if x.e.RPID() != ownRPID {
		t.Fatalf("pinned %q", x.e.RPID())
	}
	// A stored state keeps its RP ID whatever the caller passes.
	x.rpid = "other.example.org"
	x.reopen()
	if x.e.RPID() != ownRPID {
		t.Fatalf("after restart %q", x.e.RPID())
	}
	for _, bad := range []string{"Example.org", "org", "https://example.org"} {
		x.rpid = bad
		_, err := sync.Open(x.config())
		want(t, err, sync.ErrInvalid)
	}
}

// TestRPIDHandover: a device paired from a device with a pinned RP ID gets it from the authenticated handover
// (HO-5), also when it was started with another one; the default travels as absent.
func TestRPIDHandover(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.store, x.rpid = sync.NewMemStore(), ownRPID
	x.reopen()
	ok(t, x.e.SetStatus(sync.StatusConfirmed))
	h, err := sync.DecodeHandover(x.e.Handover())
	ok(t, err)
	if h.RPID != ownRPID {
		t.Fatalf("handover RP ID %q", h.RPID)
	}
	y := x.pair("phone")
	if y.e.RPID() != ownRPID {
		t.Fatalf("paired device RP ID %q", y.e.RPID())
	}
	// A handover without an RP ID (the default, or an older client) sets the default.
	h.RPID = ""
	_, err = y.e.MergeHandover(w.ctx, h.Encode())
	ok(t, err)
	if y.e.RPID() != rpid.Default {
		t.Fatalf("after default handover %q", y.e.RPID())
	}
}

// TestRPIDEncoding: a stored state and a handover carry an RP ID only in its stored form: absent for the default,
// else a valid RP ID.
func TestRPIDEncoding(t *testing.T) {
	good := sampleState(t)
	for _, id := range []string{"", ownRPID} {
		s, err := sync.DecodeState(good.Encode())
		ok(t, err)
		s.RPID = id
		_, err = sync.DecodeState(encodeState(t, s))
		ok(t, err)
		h := sync.Handover{RPID: id}
		_, err = sync.DecodeHandover(h.Encode())
		ok(t, err)
	}
	for _, id := range []string{rpid.Default, "EXAMPLE.org", "localhost"} {
		s, err := sync.DecodeState(good.Encode())
		ok(t, err)
		s.RPID = id
		_, err = sync.DecodeState(encodeState(t, s))
		want(t, err, sync.ErrState)
		h := sync.Handover{RPID: id}
		_, err = sync.DecodeHandover(h.Encode())
		want(t, err, sync.ErrMalformed)
	}
}
