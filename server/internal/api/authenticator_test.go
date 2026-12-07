package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	fx "github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/server/internal/auth"
)

// authenticator is a minimal software WebAuthn authenticator (ES256, attestation "none") for tests. It plays the
// platform: it builds clientDataJSON with the origin https://symbolon.space.
type authenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
}

func newAuthenticator(t *testing.T) *authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{t: t, key: key, credID: randBytes(32)}
}

var b64 = base64.RawURLEncoding

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
	} `json:"publicKey"`
}

func challengeOf(t *testing.T, optionsJSON []byte) string {
	var o options
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		t.Fatal(err)
	}
	return o.PublicKey.Challenge
}

func clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": auth.DefaultOrigin, "crossOrigin": false})
	return b
}

func (a *authenticator) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(auth.DefaultRPID))
	flags := byte(0x01 | 0x04) // user present, user verified
	if attested {
		flags |= 0x40
	}
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if attested {
		pub, err := a.key.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			a.t.Fatal(err)
		}
		cose, err := fx.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
		if err != nil {
			a.t.Fatal(err)
		}
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(out, a.credID...)
		out = append(out, cose...)
	}
	return out
}

// attest answers creation options; ext is the clientExtensionResults to send.
func (a *authenticator) attest(optionsJSON []byte, ext map[string]any) []byte {
	cd := clientData("webauthn.create", challengeOf(a.t, optionsJSON))
	obj, err := fx.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(true)})
	if err != nil {
		a.t.Fatal(err)
	}
	return a.response(map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(obj)}, ext)
}

// assert answers request options for the account (user handle).
func (a *authenticator) assert(optionsJSON, userHandle []byte, ext map[string]any) []byte {
	a.count++
	cd := clientData("webauthn.get", challengeOf(a.t, optionsJSON))
	ad := a.authData(false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	return a.response(map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
		"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(userHandle)}, ext)
}

func (a *authenticator) response(resp map[string]any, ext map[string]any) []byte {
	if ext == nil {
		ext = map[string]any{}
	}
	b, err := json.Marshal(map[string]any{"id": b64.EncodeToString(a.credID), "rawId": b64.EncodeToString(a.credID),
		"type": "public-key", "response": resp, "clientExtensionResults": ext})
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}
