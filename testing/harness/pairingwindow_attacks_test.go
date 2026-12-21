package harness_test

import (
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestRule_PR11_PairingWindow (OI-39, 05 PR-11): anyone who knows an account id may send pairing requests for it
// (the new device has no session), from as many addresses as a botnet has. The server takes them only while a
// device of the account holds the pairing window open, so bots occupy nothing outside it; a window that bots filled
// is replaced when the user starts "add device" again; a completed pairing closes the window.
func TestRule_PR11_PairingWindow(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	acct := n.acct(x.d)
	bot := func(i int) sync.Transport { return n.srv.Client(fmt.Sprintf("bot-%d", i), logs.ID{}) }
	request := func(i int) error {
		_, err := bot(i).CreatePairing(n.ctx, logs.NewID(), acct, []byte{1})
		return err
	}

	// Without a window no request is stored, however many clients send.
	for i := range 3 * memserver.MaxOpenPairing {
		wantAny(t, "request without a window", request(i), sync.ErrForbidden)
	}
	// The new device that starts before "add device" is told so.
	nd, err := account.StartPairing(acct, logsOpts("tablet"))
	noErr(t, err)
	_, err = sync.StartPairing(n.ctx, n.srv.Client("tablet", acct), nd, acct)
	wantAny(t, "new device before the window", err, sync.ErrNoPairingWindow)
	// The bots' attempts block nothing: the user starts "add device", the new device pairs.
	y := x.pair("tablet")
	if y.d.Status() != account.StatusConfirmed {
		t.Fatal("paired device not confirmed")
	}
	// The completed pairing closed the window.
	wantAny(t, "request after the pairing", request(0), sync.ErrForbidden)

	// Bots that hit an open window fill at most its places ...
	noErr(t, x.e.OpenPairingWindow(n.ctx))
	for i := range memserver.MaxOpenPairing {
		noErr(t, request(i))
	}
	wantAny(t, "request beyond the window's places", request(99), sync.ErrRateLimited)
	// ... and starting "add device" again opens a new window whose places they do not hold.
	z := x.pair("phone")
	if z.d.Status() != account.StatusConfirmed {
		t.Fatal("second paired device not confirmed")
	}
	// A device of another account cannot open this account's window: its window is its own.
	other := n.create("mallory")
	noErr(t, other.e.OpenPairingWindow(n.ctx))
	wantAny(t, "request with another account's window", request(1), sync.ErrForbidden)
}
