package forge

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func authority(t *testing.T, name string) *crypto.AuthorityKeys {
	t.Helper()
	k, err := crypto.DeriveAuthorityKeys(bytes.Repeat([]byte(name), 16), []byte(name))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEnvelope(t *testing.T) {
	a, b, c := authority(t, "a"), authority(t, "b"), authority(t, "c")
	ctx := []byte{0xa1, 0x62, 0x6f, 0x70, 0x01}
	honest := Fields{Sender: a.Kid(), Recipient: b.Kid(), EncryptTo: b.Bundle(), Ctx: ctx, Payload: []byte("p"),
		Signer: a, SignedSender: a.Kid(), SignedRecipient: b.Kid()}
	forwarded := honest
	forwarded.Recipient, forwarded.EncryptTo = c.Kid(), c.Bundle()
	unsigned := honest
	unsigned.Signer = nil
	tests := []struct {
		name      string
		f         Fields
		recipient *crypto.AuthorityKeys
		err       error
	}{
		{"honest equals SCSeal", honest, b, nil},
		{"forwarded", forwarded, c, crypto.ErrSignature},
		{"unsigned (no sig field)", unsigned, b, crypto.ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := crypto.SCOpen(tc.recipient, a.Bundle(), ctx, Envelope(tc.f))
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if err == nil {
				if !bytes.Equal(payload, []byte("p")) {
					t.Fatal("payload mismatch")
				}
			}
		})
	}
}

func TestMust(t *testing.T) {
	if must(3, nil) != 3 {
		t.Fatal("must")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	must(0, errors.New("x"))
}
