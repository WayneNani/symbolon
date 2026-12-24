package devicelayer

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestSaved (07 CS-12): the saved device state and the device keys in it open only under the device KEK; the state must
// decode and name its authority.
func TestSaved(t *testing.T) {
	d, _, err := account.Create(newWorld(t).opts())
	must(t, err)
	k, other, id := crypto.Secret(bytes.Repeat([]byte{1}, 32)), crypto.Secret(bytes.Repeat([]byte{2}, 32)), d.Authority()
	enc := d.Saved().Encode()
	got, err := OpenSaved(k, id, SealSaved(k, id, enc))
	must(t, err)
	if !bytes.Equal(got.Encode(), enc) {
		t.Fatal("another state")
	}
	kek, err := account.DeviceKEK(platform(), id)
	must(t, err)
	if keys, err := AuthorityKeys(kek, got); err != nil || keys.Kid() != d.Log().Authorities()[0].Kid() {
		t.Fatalf("device keys: %v", err)
	}
	if _, err := OpenSaved(other, id, SealSaved(k, id, enc)); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Errorf("another KEK: %v", err)
	}
	foreign := logs.NewID()
	for name, open := range map[string]func() error{
		"no state":          func() error { _, err := OpenSaved(k, id, SealSaved(k, id, []byte{0xa0})); return err },
		"another authority": func() error { _, err := OpenSaved(k, foreign, SealSaved(k, foreign, enc)); return err },
		"another file":      func() error { _, err := OpenSaved(k, id, SealFile(k, id, "x", 0, enc)); return err },
		"another counter":   func() error { _, err := OpenSaved(k, id, SealFile(k, id, FileDevice, 1, enc)); return err },
		"device keys":       func() error { _, err := AuthorityKeys(k, got); return err },
	} {
		if err := open(); !errors.Is(err, account.ErrSaved) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestRecoveryEnvelopes (05 AK-3): envelopes without a position, with a recipient that is no kid or beyond the log are
// left out.
func TestRecoveryEnvelopes(t *testing.T) {
	l := newWorld(t).d.Log()
	kid, zero, far := bytes.Repeat([]byte{7}, crypto.KidSize), uint64(0), uint64(1000)
	envs := RecoveryEnvelopes(l, []sync.Envelope{
		{Recipient: kid, LogSeq: &zero, Payload: []byte("x")},
		{Recipient: kid},
		{Recipient: []byte{1}, LogSeq: &zero},
		{Recipient: []byte{1}},
		{Recipient: kid, LogSeq: &far},
	})
	genesis, _ := l.Entry(0)
	if len(envs) != 1 || string(envs[account.EnvelopeKey{Entry: genesis.Hash(), Recipient: crypto.Kid(kid)}]) != "x" {
		t.Fatalf("envelopes %+v", envs)
	}
}
