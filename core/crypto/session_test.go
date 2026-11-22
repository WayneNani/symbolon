package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSessionKey(t *testing.T) {
	k := GenerateSessionKey()
	msg := []byte("request")
	sig, err := k.Sign("server-request", msg)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseSessionPublicKey(k.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySession(pub, "server-request", msg, sig); err != nil {
		t.Fatal(err)
	}
	again, err := SessionKeyFromSeed(k.Seed())
	if err != nil || !bytes.Equal(again.Public().Bytes(), k.Public().Bytes()) {
		t.Fatalf("seed round trip: %v", err)
	}
	other := GenerateSessionKey()
	hybrid := GenerateAuthorityKeys()
	edSig, err := hybrid.Sign("server-request", msg)
	if err != nil {
		t.Fatal(err)
	}
	hybridPub, err := ParseSessionPublicKey(hybrid.Bundle().Ed25519PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		pub   *SessionPublicKey
		label string
		msg   []byte
		sig   []byte
		want  error
	}{
		{"other key", other.Public(), "server-request", msg, sig, ErrSignature},
		{"other label", pub, "server-signin", msg, sig, ErrSignature},
		{"other message", pub, "server-request", []byte("x"), sig, ErrSignature},
		{"truncated", pub, "server-request", msg, sig[:63], ErrSignature},
		{"S not canonical", pub, "server-request", msg, addLTest(sig), ErrSignature},
		{"empty label", pub, "", msg, sig, ErrLabel},
		// The Ed25519 part of a hybrid signature never verifies as a session signature (distinct prefix).
		{"hybrid ed25519 part", hybridPub, "server-request", msg, edSig.ed, ErrSignature},
	} {
		if err := VerifySession(tc.pub, tc.label, tc.msg, tc.sig); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := k.Sign("", msg); !errors.Is(err, ErrLabel) {
		t.Errorf("sign with empty label: %v", err)
	}
	if _, err := k.Sign(strings.Repeat("a", MaxLabel+1), msg); !errors.Is(err, ErrLabel) {
		t.Errorf("sign with long label: %v", err)
	}
	if _, err := SessionKeyFromSeed(make(Secret, SessionSeedSize-1)); !errors.Is(err, ErrKeySize) {
		t.Errorf("short seed: %v", err)
	}
}

// addLTest returns sig with S replaced by S + L (little-endian addition of the group order).
func addLTest(sig []byte) []byte {
	l := []byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	out := bytes.Clone(sig)
	carry := 0
	for i := range 32 {
		v := int(out[32+i]) + int(l[i]) + carry
		out[32+i], carry = byte(v), v>>8
	}
	return out
}

func TestParseSessionPublicKey(t *testing.T) {
	for _, tc := range []struct{ name, hex string }{
		{"identity (small order)", edIdentity},
		{"non-canonical", edNonCanonical},
		{"short", "01"},
	} {
		if _, err := ParseSessionPublicKey(unhex(t, tc.hex)); !errors.Is(err, ErrPublicKey) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestSessionKeyRedacted(t *testing.T) {
	k := GenerateSessionKey()
	seedHex := fmt.Sprintf("%x", []byte(k.Seed()))
	for _, o := range []string{k.String(), k.GoString(), fmt.Sprintf("%v %+v %#v %s %x", k, k, k, k, k), fmt.Sprintf("%v", *k)} {
		if strings.Contains(o, seedHex[:16]) || !strings.Contains(o, Redacted) {
			t.Fatalf("not redacted: %s", o)
		}
	}
}

func TestVectorsSessionSig(t *testing.T) {
	runVectors(t, "session-sig.json", func(t *testing.T, in, out map[string]string) error {
		pub, err := ParseSessionPublicKey(unhex(t, in["public_key"]))
		if err != nil {
			return err
		}
		msg := unhex(t, in["msg"])
		sigHex := in["sig"]
		if out != nil {
			k, err := SessionKeyFromSeed(unhex(t, in["seed"]))
			if err != nil {
				return err
			}
			eqHex(t, "public_key", k.Public().Bytes(), in["public_key"])
			sig, err := k.Sign(in["label"], msg)
			if err != nil {
				return err
			}
			eqHex(t, "sig", sig, out["sig"])
			sigHex = out["sig"]
		}
		return VerifySession(pub, in["label"], msg, unhex(t, sigHex))
	})
}
