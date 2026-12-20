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
	explicit := honest
	explicit.Generation, explicit.InfoGeneration = crypto.Generation, crypto.Generation
	otherGen := honest
	otherGen.Generation = 2
	otherInfo := honest
	otherInfo.InfoGeneration = 2
	tests := []struct {
		name      string
		f         Fields
		recipient *crypto.AuthorityKeys
		err       error
	}{
		{"honest equals SCSeal", honest, b, nil},
		{"forwarded", forwarded, c, crypto.ErrSignature},
		{"unsigned (no sig field)", unsigned, b, crypto.ErrMalformed},
		{"explicit generation 1", explicit, b, nil},
		{"envelope of generation 2", otherGen, b, crypto.ErrGeneration},
		{"hpke info of generation 2", otherInfo, b, crypto.ErrAuth},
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

func TestHPKE(t *testing.T) {
	a, b := authority(t, "a"), authority(t, "b")
	info, aad, pt := []byte("info"), []byte("aad"), []byte("plaintext")
	enc, ct := HPKESeal(a.Bundle(), info, aad, pt)
	got, err := HPKEOpen(a.Seed(), enc, info, aad, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := HPKEOpen(a.Seed(), enc[:len(enc)-1], info, aad, ct); err == nil {
		t.Fatal("truncated enc accepted")
	}
	if _, err := HPKEOpen(a.Seed(), enc, info, []byte("aae"), ct); err == nil {
		t.Fatal("other aad accepted")
	}
	if _, err := HPKEOpen(b.Seed(), enc, info, aad, ct); err == nil {
		t.Fatal("other recipient opened")
	}
}
