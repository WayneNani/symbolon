package sync_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

type rdvRequest struct {
	Msg []byte `cbor:"msg"`
	MAC []byte `cbor:"mac"`
}

type rdvResponse struct {
	Envelope []byte      `cbor:"env"`
	MAC      []byte      `cbor:"mac"`
	Head     logs.LogRef `cbor:"head"`
}

func enc(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	ok(t, err)
	return b
}

func yes[T any](*T) bool { return true }

func no[T any](*T) bool { return false }

func TestPairing(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	acct := x.d.Log().Account()
	tr := w.srv.Session(acct)
	_, err := sync.PairingID("not a code")
	if err == nil {
		t.Fatal("invalid code accepted")
	}
	want(t, x.e.ApprovePairing(w.ctx, x.d, "not a code", yes), crypto.ErrCodeFormat)
	// Without a pairing window the server refuses the request (05 PR-11): ErrNoPairingWindow, which is also
	// ErrForbidden. Other refusals pass unchanged.
	n, err := account.StartPairing(acct, opts("tablet"))
	ok(t, err)
	_, err = sync.StartPairing(w.ctx, tr, n, acct)
	want(t, err, sync.ErrNoPairingWindow)
	want(t, err, sync.ErrForbidden)
	_, err = sync.StartPairing(w.ctx, &faulty{Transport: tr, hook: failOn("CreatePairing")}, n, acct)
	want(t, err, errBoom)
	if errors.Is(err, sync.ErrNoPairingWindow) {
		t.Fatal("another refusal reported as a missing pairing window")
	}
	// A window that the server does not open is reported, and nothing is opened.
	x.withFaults(failOn("OpenPairingWindow"))
	want(t, x.e.OpenPairingWindow(w.ctx), errBoom)
	_, err = sync.StartPairing(w.ctx, tr, n, acct)
	want(t, err, sync.ErrNoPairingWindow)
	x.withFaults(nil)
	start := func() (*account.NewDevice, []byte) {
		ok(t, x.e.OpenPairingWindow(w.ctx)) // "add device" on x first
		n, err := account.StartPairing(acct, opts("tablet"))
		ok(t, err)
		poll, err := sync.StartPairing(w.ctx, tr, n, acct)
		ok(t, err)
		return n, poll
	}
	ok(t, x.e.OpenPairingWindow(w.ctx))
	// Unknown pairing id.
	n, err = account.StartPairing(acct, opts("tablet"))
	ok(t, err)
	want(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), yes), sync.ErrNotFound)
	// An undecodable or forged request.
	_, err = tr.CreatePairing(w.ctx, n.PairingID(), acct, []byte{0xff})
	ok(t, err)
	want(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), yes), sync.ErrMalformed)
	n2, err := account.StartPairing(acct, opts("tablet"))
	ok(t, err)
	u, _ := n2.Upload()
	_, err = tr.CreatePairing(w.ctx, n2.PairingID(), acct, enc(t, rdvRequest{Msg: u, MAC: make([]byte, 32)}))
	ok(t, err)
	want(t, x.e.ApprovePairing(w.ctx, x.d, n2.Code(), yes), account.ErrPairing)
	// Declined by the user; not ready yet.
	n, poll := start()
	want(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), no), sync.ErrDeclined)
	_, _, err = sync.FinishPairing(w.ctx, tr, n, acct, poll)
	want(t, err, sync.ErrNotReady)
	_, _, err = sync.FinishPairing(w.ctx, tr, n, acct, make([]byte, 32))
	want(t, err, sync.ErrNotFound)
	// Completing fails.
	n, _ = start()
	x.withFaults(failOn("CompletePairing"))
	want(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), yes), errBoom)
	x.reopen()
	// A forged response: mac_c fails on N (PR-2); an undecodable one.
	n, poll = start()
	ok(t, tr.CompletePairing(w.ctx, n.PairingID(), enc(t, rdvResponse{Envelope: []byte{1}, MAC: []byte{2}})))
	_, _, err = sync.FinishPairing(w.ctx, tr, n, acct, poll)
	want(t, err, account.ErrPairing)
	n, poll = start()
	ok(t, tr.CompletePairing(w.ctx, n.PairingID(), []byte{0xff}))
	_, _, err = sync.FinishPairing(w.ctx, tr, n, acct, poll)
	want(t, err, sync.ErrMalformed)
	// The account log cannot be fetched.
	n, poll = start()
	ok(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), yes))
	_, _, err = sync.FinishPairing(w.ctx, &faulty{Transport: tr, hook: failOn("GetLog")}, n, acct, poll)
	want(t, err, errBoom)
	// The full flow.
	y := x.pair("phone")
	if y.d.Status() != account.StatusConfirmed {
		t.Fatal("paired device not confirmed")
	}
	// An unconfirmed device cannot approve (UC-2).
	u1 := unlock(t, x)
	n, _ = start()
	want(t, u1.e.ApprovePairing(w.ctx, u1.d, n.Code(), yes), logs.ErrUnconfirmed)
	// Publishing fails (last: the device has then committed an entry the server does not have).
	n, _ = start()
	x.withFaults(failOn("AppendLog"))
	want(t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), yes), errBoom)
}

// TestPairingInTwoSteps: the apps receive a request, show it and complete exactly that request (05 PR-10). The
// request is fetched once: a request the server swaps in afterwards is not used, and the same code cannot be
// received a second time on the device (PR-5).
func TestPairingInTwoSteps(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	acct := x.d.Log().Account()
	tr := w.srv.Session(acct)
	ok(t, x.e.OpenPairingWindow(w.ctx))
	n, err := account.StartPairing(acct, opts("tablet"))
	ok(t, err)
	poll, err := sync.StartPairing(w.ctx, tr, n, acct)
	ok(t, err)
	req, err := x.e.ReceivePairing(w.ctx, x.d, n.Code())
	ok(t, err)
	if req.Name != "tablet" || req.Authority() != n.Authority() {
		t.Fatalf("request %q", req.Name)
	}
	// The server replaces U with another device's upload under the same id: the shown request stays.
	other, err := account.StartPairing(acct, opts("intruder"))
	ok(t, err)
	u, mac := other.Upload()
	_, _ = tr.CreatePairing(w.ctx, n.PairingID(), acct, enc(t, rdvRequest{Msg: u, MAC: mac}))
	_, err = x.e.ReceivePairing(w.ctx, x.d, n.Code())
	want(t, err, account.ErrPairing) // used once (PR-5)
	ok(t, x.e.CompletePairing(w.ctx, x.d, req))
	d, _, err := sync.FinishPairing(w.ctx, tr, n, acct, poll)
	ok(t, err)
	if d.Authority() != n.Authority() {
		t.Fatal("paired another authority")
	}
	_, err = x.e.ReceivePairing(w.ctx, x.d, "not a code")
	want(t, err, crypto.ErrCodeFormat)
}

// unlock adds a passkey on x and joins a new, unconfirmed device through it (05 §2).
func unlock(t testing.TB, x *dev) *dev {
	t.Helper()
	w := x.w
	acct := x.d.Log().Account()
	prf, id := bytes.Repeat([]byte{7}, 32), logs.NewID()
	out, err := x.d.AddPasskey(prf, id, []byte("cred-"+id.String()), true, "key")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	keys, err := crypto.DeriveAuthorityKeysOf(testGen(), prf, id[:])
	ok(t, err)
	kid := keys.Kid()
	got, err := x.tr.GetEnvelopes(w.ctx, kid[:], 0)
	ok(t, err)
	envs := account.Envelopes{}
	for _, env := range got {
		e, _ := x.d.Log().Entry(*env.LogSeq)
		envs[account.EnvelopeKey{Entry: e.Hash(), Recipient: kid}] = env.Payload
	}
	served, err := x.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	ok(t, err)
	var entries []*logs.Entry
	for _, b := range served {
		e, err := logs.Decode(b)
		ok(t, err)
		entries = append(entries, e)
	}
	d, joined, err := account.UnlockWithPasskey(acct, account.PasskeyUnlock{Served: entries, Envelopes: envs, Authority: id,
		PRF: prf}, opts("unlocked"))
	ok(t, err)
	u := w.device(d, w.srv.Session(acct), sync.JoinedPasskey)
	ok(t, u.e.SetStatus(sync.StatusUnconfirmed))
	ok(t, u.e.Publish(w.ctx, joined))
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	return u
}

func TestConfirmation(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	tr := w.srv.Session(x.d.Log().Account())
	behind := x.pair("phone") // paired before the unlock and never synced since
	u := unlock(t, x)
	_, err := sync.ConfirmationID("bad")
	if err == nil {
		t.Fatal("invalid code accepted")
	}
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, "bad", yes), crypto.ErrCodeFormat)
	start := func(d *dev) (*account.ConfirmSession, []byte) {
		s, err := d.d.StartConfirmation()
		ok(t, err)
		poll, err := sync.StartConfirmation(w.ctx, tr, s)
		ok(t, err)
		return s, poll
	}
	s, err := u.d.StartConfirmation()
	ok(t, err)
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes), sync.ErrNotFound)
	_, err = tr.CreateConfirmation(w.ctx, s.ID(), []byte{0xff})
	ok(t, err)
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes), sync.ErrMalformed)
	s, _ = start(u)
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), no), sync.ErrDeclined)
	_, err = u.e.FinishConfirmation(w.ctx, s, make([]byte, 32))
	want(t, err, sync.ErrNotFound)
	s, poll := start(u)
	_, err = u.e.FinishConfirmation(w.ctx, s, poll)
	want(t, err, sync.ErrNotReady)
	// An unconfirmed device cannot confirm (UC-2).
	u2 := unlock(t, x)
	s, _ = start(u)
	want(t, u2.e.ApproveConfirmation(w.ctx, u2.d, s.Code(), yes), logs.ErrUnconfirmed)
	// A forged request: mac_q fails (CF-1).
	s, err = u.d.StartConfirmation()
	ok(t, err)
	q, _ := s.Upload()
	_, err = tr.CreateConfirmation(w.ctx, s.ID(), enc(t, rdvRequest{Msg: q, MAC: make([]byte, 32)}))
	ok(t, err)
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes), account.ErrConfirm)
	// The confirming device is behind the unconfirmed device's head: it syncs first, so there is no false alarm
	// (CF-2 compares with the synced log).
	s, _ = start(u)
	ok(t, behind.e.ApproveConfirmation(w.ctx, behind.d, s.Code(), yes))
	behind.withFaults(failOn("GetLog"))
	s, _ = start(u)
	want(t, behind.e.ApproveConfirmation(w.ctx, behind.d, s.Code(), yes), errBoom)
	behind.reopen()
	x.withFaults(failOn("CompleteConfirmation"))
	s, _ = start(u)
	want(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes), errBoom)
	x.reopen()
	// A forged or undecodable response; the account log cannot be fetched.
	s, poll = start(u)
	ok(t, tr.CompleteConfirmation(w.ctx, s.ID(), enc(t, rdvResponse{Envelope: []byte{1}, MAC: []byte{2}})))
	_, err = u.e.FinishConfirmation(w.ctx, s, poll)
	want(t, err, account.ErrConfirm)
	s, poll = start(u)
	ok(t, tr.CompleteConfirmation(w.ctx, s.ID(), []byte{0xff}))
	_, err = u.e.FinishConfirmation(w.ctx, s, poll)
	want(t, err, sync.ErrMalformed)
	s, poll = start(u)
	ok(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes))
	fe, err := u.open(func(c *sync.Config) { c.Transport = &faulty{Transport: tr, hook: failOn("GetLog")} })
	ok(t, err)
	_, err = fe.FinishConfirmation(w.ctx, s, poll)
	want(t, err, errBoom)
	// The full flow: confirmed, handover merged (the head written before).
	s, poll = start(u)
	ok(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes))
	_, err = u.e.LoadKeyring(w.ctx, u.d)
	ok(t, err)
	_, err = u.e.FinishConfirmation(w.ctx, s, poll)
	ok(t, err)
	if u.d.Status() != account.StatusConfirmed || u.e.State().Status != sync.StatusConfirmed {
		t.Fatal("not confirmed")
	}
	if u.e.State().Heads[0].Hash != x.e.State().Heads[0].Hash {
		t.Fatal("handover not merged")
	}
	// A response without handover; the status cannot be stored.
	s, poll = start(u2)
	q2, mac2 := s.Upload()
	req, err := x.d.ReceiveConfirmation(s.Code(), q2, mac2)
	ok(t, err)
	resp, err := x.d.ApproveConfirmation(req, nil)
	ok(t, err)
	ok(t, tr.CompleteConfirmation(w.ctx, s.ID(), enc(t, rdvResponse{Envelope: resp.Envelope, MAC: resp.MAC, Head: resp.Head})))
	conflicts, err := u2.e.FinishConfirmation(w.ctx, s, poll)
	ok(t, err)
	if conflicts != nil {
		t.Fatal(conflicts)
	}
	u3 := unlock(t, x)
	s, poll = start(u3)
	ok(t, x.e.ApproveConfirmation(w.ctx, x.d, s.Code(), yes))
	// only the status fails to persist (the handover would merge): the failure is returned
	fs, err := u3.open(func(c *sync.Config) { c.Store = failingIn{Store: u3.store, fn: ".(*Engine).SetStatus"} })
	ok(t, err)
	_, err = fs.FinishConfirmation(w.ctx, s, poll)
	want(t, err, errBoom)
}
