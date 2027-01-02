package webauthn

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"math"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// IDSize is the size of the random credential id of a new passkey (PA-2).
const IDSize = 32

// Flags of the authenticator data (WebAuthn §6.1).
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
	flagAttested       = 0x40
)

// ClientData is the client data of one ceremony: built here, or known only by the hash the browser gave.
type ClientData struct {
	json []byte
	hash [sha256.Size]byte
}

// hiddenClientData stands in the response for client data that the browser built and puts there itself.
const hiddenClientData = "{}"

// HashedClientData is the client data of a browser that gave only their SHA-256 hash (PA-8).
func HashedClientData(hash []byte) (ClientData, error) {
	if len(hash) != sha256.Size {
		return ClientData{}, ErrOptions
	}
	return ClientData{json: []byte(hiddenClientData), hash: [sha256.Size]byte(hash)}, nil
}

// ClientData builds the client data of this registration for a site (WebAuthn §5.8.1.1).
func (c *Creation) ClientData(s Site) ClientData {
	return clientData("webauthn.create", c.Challenge, s)
}

// ClientData builds the client data of this assertion for a site.
func (r *Request) ClientData(s Site) ClientData { return clientData("webauthn.get", r.Challenge, s) }

// clientData serialises as §5.8.1.1 asks for, byte for byte. Nothing needs escaping: the challenge is base64url and
// NewSite checked the origin. Only top-level frames reach the app, so crossOrigin is false.
func clientData(typ string, challenge []byte, s Site) ClientData {
	b := []byte(`{"type":"` + typ + `","challenge":"`)
	b = append(b, encode(challenge)...)
	b = append(b, `","origin":"`+s.Origin+`","crossOrigin":false}`...)
	return ClientData{json: b, hash: sha256.Sum256(b)}
}

func encode(b []byte) []byte { return must(b64url(b).MarshalText()) }

// coseKey is an ES256 public key (RFC 9053 §7.1.1).
type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type attestationObject struct {
	Format    string   `cbor:"fmt"`
	Statement struct{} `cbor:"attStmt"`
	AuthData  []byte   `cbor:"authData"`
}

type response[T any] struct {
	ID         b64url `json:"id"`
	RawID      b64url `json:"rawId"`
	Response   T      `json:"response"`
	Attachment string `json:"authenticatorAttachment"`
	Extensions struct {
		CredProps *credProps `json:"credProps,omitempty"`
	} `json:"clientExtensionResults"`
	Type string `json:"type"`
}

type credProps struct {
	RK bool `json:"rk"`
}

type attestationResponse struct {
	ClientData  b64url   `json:"clientDataJSON"`
	AuthData    b64url   `json:"authenticatorData"`
	Transports  []string `json:"transports"`
	PublicKey   b64url   `json:"publicKey"`
	Algorithm   int      `json:"publicKeyAlgorithm"`
	Attestation b64url   `json:"attestationObject"`
}

type assertionResponse struct {
	ClientData b64url `json:"clientDataJSON"`
	AuthData   b64url `json:"authenticatorData"`
	Signature  b64url `json:"signature"`
	UserHandle b64url `json:"userHandle"`
}

// Response returns the RegistrationResponseJSON of a new passkey with the credential id and the public key of
// crypto.GeneratePasskey: attestation none, no AAGUID, backed up (PA-4). verified says that the user was verified for
// this request (PA-5). The caller releases it only once the passkey is stored (PA-9).
func (c *Creation) Response(cd ClientData, rpID string, id, public []byte, verified bool) []byte {
	xy := public[len(public)-2*coordinate:]
	ad := authData(rpID, flagAttested|flags(verified, false), 0)
	ad = append(ad, make([]byte, aaguidSize)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id))) //nolint:gosec // G115: IDSize bytes
	ad = append(ad, id...)
	ad = append(ad, must(cbor.Marshal(coseKey{Kty: 2, Alg: algES256, Crv: 1, X: xy[:coordinate], Y: xy[coordinate:]}))...)
	r := newResponse(id, attestationResponse{ClientData: cd.json, AuthData: ad, Transports: []string{"internal"},
		PublicKey: public, Algorithm: algES256,
		Attestation: must(cbor.Marshal(attestationObject{Format: "none", AuthData: ad}))})
	if c.credProps {
		r.Extensions.CredProps = &credProps{RK: true}
	}
	return must(json.Marshal(r))
}

const (
	coordinate = 32 // of a P-256 point
	aaguidSize = 16
)

// Sign returns the AuthenticationResponseJSON of a stored passkey at the time now (Unix seconds). verified says that
// the user was verified for this request (PA-5). crypto.ErrPasskeyKey reports a key that PA-2 does not allow.
func Sign(cd ClientData, k *items.Passkey, verified bool, now uint64) ([]byte, error) {
	ad := authData(k.RPID, flags(verified, k.DeviceBound), counter(k.Counter, now))
	sig, err := crypto.SignPasskey(k.PrivateKey, slices.Concat(ad, cd.hash[:]))
	if err != nil {
		return nil, err
	}
	return must(json.Marshal(newResponse(k.CredentialID, assertionResponse{ClientData: cd.json, AuthData: ad,
		Signature: sig, UserHandle: k.UserHandle}))), nil
}

func newResponse[T any](id []byte, v T) *response[T] {
	return &response[T]{ID: id, RawID: id, Response: v, Attachment: "platform", Type: publicKey}
}

// authData returns the authenticator data up to the counter (WebAuthn §6.1).
func authData(rpID string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	return binary.BigEndian.AppendUint32(append(h[:], flags), count)
}

// flags are UP, UV if verified, and BE with BS unless the credential is bound to its device (PA-4).
func flags(verified, deviceBound bool) byte {
	f := byte(flagUserPresent)
	if verified {
		f |= flagUserVerified
	}
	if !deviceBound {
		f |= flagBackupEligible | flagBackedUp
	}
	return f
}

// counter is 0 for a passkey without a counter; an imported one with a counter goes on with the clock, so that no use
// writes a revision (PA-6).
func counter(stored, now uint64) uint32 {
	if stored == 0 {
		return 0
	}
	return uint32(min(max(stored, now), math.MaxUint32))
}

// must panics on an encoding error of a fixed structure, a programming error.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
