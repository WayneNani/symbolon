package account

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// The fuzz targets act as an adversary who knows the code: they MAC arbitrary bytes so that the decoders behind
// the MAC checks are reached.

func FuzzReceivePairing(f *testing.F) {
	_, e := newWorld(&testing.T{})
	n, _ := StartPairing(e.Log().Account(), opts("n"))
	u, _ := n.Upload()
	f.Add(u)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		e.used = map[logs.ID]bool{}
		_, _ = e.ReceivePairing(n.Code(), b, must(crypto.MAC(n.kp, "pairing-upload", b)))
	})
}

func FuzzReceiveConfirmation(f *testing.F) {
	w, d := newWorld(&testing.T{})
	pk := logs.NewID()
	out, _ := d.AddPasskey(prf(1), pk, []byte("c"), true, "k")
	w.store(out)
	u, out, _ := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("u"))
	w.store(out)
	_, _ = d.Sync(w.served())
	s, _ := u.StartConfirmation()
	q, _ := s.Upload()
	f.Add(q)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = d.ReceiveConfirmation(s.Code(), b, must(crypto.MAC(s.kc, "confirm-request", b)))
	})
}

func FuzzPairingFinish(f *testing.F) {
	w, e := newWorld(&testing.T{})
	n, _ := StartPairing(w.account, opts("n"))
	u, mac := n.Upload()
	req, _ := e.ReceivePairing(n.Code(), u, mac)
	resp, out, _ := e.ApprovePairing(req, nil)
	w.store(out)
	served := w.served()
	f.Add(resp.Envelope)
	f.Fuzz(func(t *testing.T, env []byte) {
		r := *resp
		r.Envelope = env
		if sender, ok := envelopeSender(env); ok {
			r.MAC = must(crypto.MAC(n.kp, "pairing-confirm", mustCBOR(pairingConfirm{Pairing: n.pid, Account: n.account,
				Authority: n.authority, Bundle: n.keys.Kid(), Sender: sender, Head: r.Head,
				Envelope: logs.HashOf(env)})))
		}
		_, _, _ = n.Finish(r, served)
	})
}

// FuzzDecodeSaved: a saved device state either is rejected or re-encodes to exactly the input (canonical form).
func FuzzDecodeSaved(f *testing.F) {
	_, d := newWorld(&testing.T{})
	f.Add(d.Saved().Encode())
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeSaved(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Encode(), b) {
			t.Fatalf("not canonical: %x", b)
		}
	})
}
