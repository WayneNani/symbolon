package account

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Tests that pin exact boundaries and loop control (mutation testing). Equivalent mutants are listed in
// docs/mutation-equivalents.md.

// TestExactLimits: names, uploads, handovers, envelopes and saved states of exactly the maximum size pass the size
// check.
func TestExactLimits(t *testing.T) {
	w, d := newWorld(t)
	// A device name of MaxName bytes is valid on both sides of a pairing.
	n, err := StartPairing(w.account, opts(strings.Repeat("n", MaxName)))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	if len(req.Name) != MaxName {
		t.Fatal("name")
	}
	// A handover of MaxHandover bytes (one CBOR byte string).
	h := mustCBOR(make([]byte, MaxHandover-3)) // 3-byte length header
	if len(h) != MaxHandover {
		t.Fatal("handover size", len(h))
	}
	_, approved, err := d.ApprovePairing(req, h)
	ok(t, err)
	w.store(approved)
	is(t, checkHandover(append(h, 0)), ErrOptions)
	// An upload of MaxUpload bytes passes the size check and fails decoding (the error carries the decoder's cause).
	n2, err := StartPairing(w.account, opts("x"))
	ok(t, err)
	big := make([]byte, MaxUpload)
	_, err = d.ReceivePairing(n2.Code(), big, must(crypto.MAC(n2.kp, "pairing-upload", big)))
	is(t, err, ErrPairing)
	if err == ErrPairing {
		t.Fatal("rejected by the size check")
	}
	// The same for a confirmation request.
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("c"), true, "k")
	ok(t, err)
	w.store(out)
	un, _, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("u"))
	ok(t, err)
	s, err := un.StartConfirmation()
	ok(t, err)
	_, err = d.ReceiveConfirmation(s.Code(), big, must(crypto.MAC(s.kc, "confirm-request", big)))
	is(t, err, ErrConfirm)
	if err == ErrConfirm {
		t.Fatal("rejected by the size check")
	}
	// An envelope header of exactly MaxEnvelopeSize bytes is read.
	hdr := func(n int) []byte {
		return mustCBOR(envHeader{Sender: crypto.Kid{1}, Ctx: []byte{}, Enc: []byte{}, Ct: make([]byte, n)})
	}
	base := crypto.MaxEnvelopeSize / 2
	env := hdr(base + crypto.MaxEnvelopeSize - len(hdr(base)))
	if len(env) != crypto.MaxEnvelopeSize {
		t.Fatal("envelope size", len(env))
	}
	if sender, ok := envelopeSender(env); !ok || sender != (crypto.Kid{1}) {
		t.Fatal("envelope of MaxEnvelopeSize")
	}
	if _, ok := envelopeSender(append(env, 0)); ok {
		t.Fatal("envelope above MaxEnvelopeSize")
	}
	// A saved state of exactly MaxSaved bytes decodes.
	sv := d.Saved()
	sized := func(n int) []byte {
		x := *sv
		x.Local.AuthorityWrap = make([]byte, n)
		return x.Encode()
	}
	m := MaxSaved - 1000 + MaxSaved - len(sized(MaxSaved-1000)) // same 5-byte length header
	if len(sized(m)) != MaxSaved {
		t.Fatal("saved size")
	}
	if _, err := DecodeSaved(sized(m)); err != nil {
		t.Fatal("saved state of MaxSaved", err)
	}
	if _, err := DecodeSaved(sized(m + 1)); err != ErrSaved {
		t.Fatal("saved state above MaxSaved", err)
	}
}

// TestSyncInvalidAtFirstPending: an invalid served entry where the first pending entry was to go is reported as
// invalid, not as a lost race.
func TestSyncInvalidAtFirstPending(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	_, err := d.AddCredential([]byte("d"), "d")
	ok(t, err)
	out, err := e.AddCredential([]byte("e"), "e")
	ok(t, err)
	forged := out.Account[0].WithSigs(nil).Sign(crypto.GenerateAuthorityKeys())
	served := append(w.served(), roundTrip(t, []*logs.Entry{forged})...)
	at := d.Log().Len() - 1
	_, err = d.Sync(served[at:])
	is(t, err, logs.ErrUnauthorised)
}

// TestAKHistoryGaps: LoadAKChain continues below an epoch it already holds, and OpenKeyring skips epochs whose AK the
// device does not hold.
func TestAKHistoryGaps(t *testing.T) {
	w, d := newWorld(t)
	pv := w.personal()
	wrap0 := w.kinds[BlobKeyring][0]
	e := pairWith(t, w, d, "e")
	ak0 := d.AK()
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	// The new personal TK opens from its keyring wrap under AK_1 (TK-2).
	var kb []byte
	for _, b := range out.Blobs {
		if b.Kind == BlobKeyring {
			kb = b.Bytes
		}
	}
	tk1, err := d.OpenKeyring(w.personal(), 1, kb)
	ok(t, err)
	if len(tk1) != 32 {
		t.Fatal("tk1")
	}
	// e has not adopted the rotation: the log's epoch-1 AK is missing, its epoch-0 AK still opens old wraps.
	_, err = e.Sync(w.served())
	ok(t, err)
	_, err = e.OpenKeyring(pv, 0, wrap0)
	ok(t, err)
	ak1 := d.AK()
	out, err = d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	f := pairWith(t, w, d, "f") // holds AK_2 only
	ok(t, f.SetAK(1, ak1))
	n, err := f.LoadAKChain(w.kinds[BlobAKPrev])
	ok(t, err)
	if n != 1 {
		t.Fatal("chain below a held epoch", n)
	}
	if got, _ := f.heldAK(0); !bytes.Equal(got, ak0) {
		t.Fatal("AK_0")
	}
}
