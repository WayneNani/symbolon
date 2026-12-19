package ctap

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/rpid"
)

// RP is the relying party of every ceremony: the account's pinned RP ID (spec/02 §13, 07 RI-2), never a value from
// the server (SK-1). Only NewRP and DefaultRP make one; the zero RP matches no credential and no server.
type RP struct{ id string }

// DefaultRP is the project RP ID rpid.Default.
var DefaultRP = RP{id: rpid.Default}

// NewRP returns the relying party of a valid RP ID (rpid.Check), else rpid.ErrInvalid.
func NewRP(id string) (RP, error) {
	if err := rpid.Check(id); err != nil {
		return RP{}, err
	}
	return RP{id: id}, nil
}

// ID returns the RP ID.
func (r RP) ID() string { return r.id }

// Origin returns the origin native clients put into the client data, https://<RP ID> (SK-1).
func (r RP) Origin() string { return rpid.Origin(r.id) }

// hash returns the rpIdHash of authenticator data, SHA-256 of the RP ID (SK-3).
func (r RP) hash() []byte {
	h := sha256.Sum256([]byte(r.id))
	return h[:]
}

// mismatch is the error for options that name another RP ID than rp: it names both when the server's is a valid RP
// ID, so that the user sees which domain the server is configured for.
func (r RP) mismatch(got string) error {
	if rpid.Check(got) != nil {
		return ErrRPID
	}
	return fmt.Errorf("%w: the server uses %s, this account %s", ErrRPID, got, r.id)
}

// Limits of the server's options (SK-4, SK-7).
const (
	maxOptions     = 64 << 10
	minChallenge   = 16
	maxChallenge   = 64
	maxUserID      = 64
	maxUserName    = 256
	maxCredentials = 64
)

// COSE algorithms a registration may ask for (SK-4: ES256 and EdDSA, in the server's order).
const (
	algES256 = -7
	algEdDSA = -8
)

// CreationOptions are the parts of the server's PublicKeyCredentialCreationOptions a registration uses.
type CreationOptions struct {
	Challenge       []byte
	UserID          []byte
	UserName        string
	UserDisplayName string
	Algorithms      []int
	Exclude         [][]byte
	// credProtect is the credProtect level to request where the key supports it (0: none); only the dedicated
	// unlock credential sets it (07 KS-9), never the server's options.
	credProtect int
}

// RequestOptions are the parts of the server's PublicKeyCredentialRequestOptions an assertion uses.
type RequestOptions struct {
	Challenge []byte
	Allow     [][]byte
}

type jsonCred struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type creationJSON struct {
	PublicKey struct {
		RP *struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"user"`
		Challenge string `json:"challenge"`
		Params    []struct {
			Type string `json:"type"`
			Alg  int    `json:"alg"`
		} `json:"pubKeyCredParams"`
		Exclude []jsonCred `json:"excludeCredentials"`
	} `json:"publicKey"`
}

type requestJSON struct {
	PublicKey struct {
		Challenge string     `json:"challenge"`
		RPID      *string    `json:"rpId"`
		Allow     []jsonCred `json:"allowCredentials"`
	} `json:"publicKey"`
}

// ParseCreationOptions reads the server's creation options (go-webauthn's CredentialCreation JSON) and checks them
// against SK-1 and SK-4: the RP id, if present, is rp's; the challenge has 16…64 bytes; the user id 1…64 bytes; at
// most 64 excluded credentials of 1…1023 bytes. Algorithms other than ES256 and EdDSA are dropped; none left is
// ErrOptions.
func ParseCreationOptions(b []byte, rp RP) (*CreationOptions, error) {
	var j creationJSON
	if err := decodeOptions(b, &j); err != nil {
		return nil, err
	}
	pk := j.PublicKey
	if pk.RP != nil {
		if pk.RP.ID != rp.id {
			return nil, rp.mismatch(pk.RP.ID)
		}
	}
	o := &CreationOptions{UserName: pk.User.Name, UserDisplayName: pk.User.DisplayName}
	var err error
	if o.Challenge, err = challengeOf(pk.Challenge); err != nil {
		return nil, err
	}
	if o.UserID, err = sized(pk.User.ID, 1, maxUserID); err != nil {
		return nil, err
	}
	if len(o.UserName) > maxUserName {
		return nil, ErrOptions
	}
	if len(o.UserDisplayName) > maxUserName {
		return nil, ErrOptions
	}
	for _, p := range pk.Params {
		if acceptedAlg(p.Type, p.Alg) {
			o.Algorithms = append(o.Algorithms, p.Alg)
		}
	}
	if len(o.Algorithms) == 0 {
		return nil, ErrOptions
	}
	if o.Exclude, err = credentialIDs(pk.Exclude); err != nil {
		return nil, err
	}
	return o, nil
}

func acceptedAlg(typ string, alg int) bool {
	if typ != credTypeName {
		return false
	}
	if alg == algES256 {
		return true
	}
	return alg == algEdDSA
}

// ParseRequestOptions reads the server's request options (go-webauthn's CredentialAssertion JSON) and checks
// them against SK-1 and SK-7: the RP id, if present, is rp's; the challenge has 16…64 bytes; 1…64 allowed
// credentials of 1…1023 bytes (Symbolon credentials are not discoverable, SK-4).
func ParseRequestOptions(b []byte, rp RP) (*RequestOptions, error) {
	var j requestJSON
	if err := decodeOptions(b, &j); err != nil {
		return nil, err
	}
	pk := j.PublicKey
	if pk.RPID != nil {
		if *pk.RPID != rp.id {
			return nil, rp.mismatch(*pk.RPID)
		}
	}
	o := &RequestOptions{}
	var err error
	if o.Challenge, err = challengeOf(pk.Challenge); err != nil {
		return nil, err
	}
	if o.Allow, err = credentialIDs(pk.Allow); err != nil {
		return nil, err
	}
	if len(o.Allow) == 0 {
		return nil, ErrOptions
	}
	return o, nil
}

func decodeOptions(b []byte, v any) error {
	if len(b) > maxOptions {
		return ErrOptions
	}
	if err := json.Unmarshal(b, v); err != nil {
		return ErrOptions
	}
	return nil
}

func challengeOf(s string) ([]byte, error) { return sized(s, minChallenge, maxChallenge) }

// sized decodes base64url (with or without padding) of lo…hi bytes.
func sized(s string, lo, hi int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, ErrOptions
	}
	if len(b) < lo {
		return nil, ErrOptions
	}
	if len(b) > hi {
		return nil, ErrOptions
	}
	return b, nil
}

func credentialIDs(list []jsonCred) ([][]byte, error) {
	if len(list) > maxCredentials {
		return nil, ErrOptions
	}
	var out [][]byte
	for _, c := range list {
		if c.Type != credTypeName {
			continue
		}
		id, err := sized(c.ID, 1, MaxCredentialID)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// Ceremony types of the client data.
const (
	typeCreate = "webauthn.create"
	typeGet    = "webauthn.get"
)

// clientData returns the client data JSON of SK-1: type, challenge, origin (of rp), crossOrigin in this order.
func clientData(typ string, challenge []byte, rp RP) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + b64(challenge) + `","origin":"` + rp.Origin() +
		`","crossOrigin":false}`)
}

func clientDataHash(cd []byte) []byte {
	h := sha256.Sum256(cd)
	return h[:]
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// attestationNone is the attestation object of a registration with format "none" (SK-4 step 3).
type attestationNone struct {
	Fmt      string         `cbor:"fmt"`
	AttStmt  map[string]any `cbor:"attStmt"`
	AuthData []byte         `cbor:"authData"`
}

type credentialJSON struct {
	ID         string         `json:"id"`
	RawID      string         `json:"rawId"`
	Type       string         `json:"type"`
	Response   any            `json:"response"`
	Extensions map[string]any `json:"clientExtensionResults"`
	Attachment string         `json:"authenticatorAttachment"`
}

type attestationResponseJSON struct {
	ClientDataJSON    string   `json:"clientDataJSON"`
	AttestationObject string   `json:"attestationObject"`
	Transports        []string `json:"transports"`
}

type assertionResponseJSON struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// credentialResponse returns the PublicKeyCredential JSON the server verifies. clientExtensionResults is always
// empty: PRF results never leave the client (SK-7 step 5, SV-3).
func credentialResponse(id []byte, response any) []byte {
	b, err := json.Marshal(credentialJSON{ID: b64(id), RawID: b64(id), Type: credTypeName, Response: response,
		Extensions: map[string]any{}, Attachment: "cross-platform"})
	invariant(err) // plain strings
	return b
}

// noneAttestation encodes the attestation object with format none over anonymised authenticator data.
func noneAttestation(authData []byte) []byte {
	b, err := encMode.Marshal(attestationNone{Fmt: "none", AttStmt: map[string]any{}, AuthData: authData})
	invariant(err) // a fixed structure
	return b
}

// equalID reports whether two credential ids are equal.
func equalID(a, b []byte) bool { return bytes.Equal(a, b) }
