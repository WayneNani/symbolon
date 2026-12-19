package ctap

import (
	"context"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// CTAP2 command bytes (CTAP 2.1 §6).
const (
	cmdMakeCredential = 0x01
	cmdGetAssertion   = 0x02
	cmdGetInfo        = 0x04
	cmdClientPIN      = 0x06
)

// CTAP2 status codes this package maps to its own errors (CTAP 2.1 §8.2).
const (
	statusOK                 = 0x00
	statusCredentialExcluded = 0x19
	statusOperationDenied    = 0x27
	statusKeepaliveCancel    = 0x2d
	statusNoCredentials      = 0x2e
	statusActionTimeout      = 0x2f
	statusPINInvalid         = 0x31
	statusPINBlocked         = 0x32
	statusPINAuthBlocked     = 0x34
	statusPINNotSet          = 0x35
	statusPUATRequired       = 0x36
	statusPINPolicy          = 0x37
	statusUVBlocked          = 0x3c
	statusUVInvalid          = 0x3f
)

// ClientPIN subcommands and token permissions (CTAP 2.1 §6.5).
const (
	pinGetRetries        = 0x01
	pinGetKeyAgreement   = 0x02
	pinGetToken          = 0x05
	pinGetTokenWithPerms = 0x09
	permMakeCredential   = 0x01
	permGetAssertion     = 0x02
)

// COSE values of the key agreement key (CTAP 2.1 §6.5.6: EC2, ECDH-ES+HKDF-256, P-256).
const (
	coseKtyEC2   = 2
	coseAlgECDH  = -25
	coseCrvP256  = 1
	credTypeName = "public-key"
)

// Limits of the CBOR decoder for authenticator responses (SK-2).
var (
	encMode = mustMode(cbor.CTAP2EncOptions().EncMode())
	decMode = mustMode(cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  8,
		MaxArrayElements: 256,
		MaxMapPairs:      64,
		UTF8:             cbor.UTF8RejectInvalid,
		NaN:              cbor.NaNDecodeForbidden,
		Inf:              cbor.InfDecodeForbidden,
	}.DecMode())
)

func mustMode[T any](m T, err error) T {
	invariant(err) // constant options
	return m
}

type rpEntity struct {
	ID   string `cbor:"id"`
	Name string `cbor:"name,omitempty"`
}

type userEntity struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

type credParam struct {
	Alg  int    `cbor:"alg"`
	Type string `cbor:"type"`
}

type credDescriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

// coseKey is a COSE_Key of the key agreement (only the fields this package uses; others are ignored).
type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type mcExtensions struct {
	CredProtect int  `cbor:"credProtect,omitempty"`
	HMACSecret  bool `cbor:"hmac-secret,omitempty"`
}

type hmacSecretInput struct {
	KeyAgreement coseKey `cbor:"1,keyasint"`
	SaltEnc      []byte  `cbor:"2,keyasint"`
	SaltAuth     []byte  `cbor:"3,keyasint"`
	Protocol     int     `cbor:"4,keyasint,omitempty"` // absent means protocol 1 (CTAP 2.1 §12.5)
}

type gaExtensions struct {
	HMACSecret *hmacSecretInput `cbor:"hmac-secret,omitempty"`
}

type makeCredentialReq struct {
	ClientDataHash []byte           `cbor:"1,keyasint"`
	RP             rpEntity         `cbor:"2,keyasint"`
	User           userEntity       `cbor:"3,keyasint"`
	Params         []credParam      `cbor:"4,keyasint"`
	Exclude        []credDescriptor `cbor:"5,keyasint,omitempty"`
	Extensions     *mcExtensions    `cbor:"6,keyasint,omitempty"`
	Options        map[string]bool  `cbor:"7,keyasint,omitempty"`
	PinUvAuthParam []byte           `cbor:"8,keyasint,omitempty"`
	Protocol       int              `cbor:"9,keyasint,omitempty"`
}

type makeCredentialResp struct {
	Fmt      string          `cbor:"1,keyasint"`
	AuthData []byte          `cbor:"2,keyasint"`
	AttStmt  cbor.RawMessage `cbor:"3,keyasint"`
}

type getAssertionReq struct {
	RPID           string           `cbor:"1,keyasint"`
	ClientDataHash []byte           `cbor:"2,keyasint"`
	Allow          []credDescriptor `cbor:"3,keyasint,omitempty"`
	Extensions     *gaExtensions    `cbor:"4,keyasint,omitempty"`
	Options        map[string]bool  `cbor:"5,keyasint,omitempty"`
	PinUvAuthParam []byte           `cbor:"6,keyasint,omitempty"`
	Protocol       int              `cbor:"7,keyasint,omitempty"`
}

type getAssertionResp struct {
	Credential *credDescriptor `cbor:"1,keyasint"`
	AuthData   []byte          `cbor:"2,keyasint"`
	Signature  []byte          `cbor:"3,keyasint"`
	User       *userEntity     `cbor:"4,keyasint"`
}

type clientPINReq struct {
	Protocol     int      `cbor:"1,keyasint,omitempty"`
	SubCommand   int      `cbor:"2,keyasint"`
	KeyAgreement *coseKey `cbor:"3,keyasint,omitempty"`
	PinHashEnc   []byte   `cbor:"6,keyasint,omitempty"`
	Permissions  int      `cbor:"9,keyasint,omitempty"`
	RPID         string   `cbor:"10,keyasint,omitempty"`
}

type clientPINResp struct {
	KeyAgreement *coseKey `cbor:"1,keyasint"`
	Token        []byte   `cbor:"2,keyasint"`
	Retries      *int     `cbor:"3,keyasint"`
}

// Info is what authenticatorGetInfo reports (the fields this package uses).
type Info struct {
	Versions           []string        `cbor:"1,keyasint"`
	Extensions         []string        `cbor:"2,keyasint"`
	AAGUID             []byte          `cbor:"3,keyasint"`
	Options            map[string]bool `cbor:"4,keyasint"`
	PinUvAuthProtocols []int           `cbor:"6,keyasint"`
	MaxCredentialCount int             `cbor:"7,keyasint"`
	MaxCredentialIDLen int             `cbor:"8,keyasint"`
}

// HMACSecret reports whether the authenticator supports the hmac-secret extension.
func (i *Info) HMACSecret() bool { return contains(i.Extensions, "hmac-secret") }

// BuiltInUV reports built-in user verification that is configured (option uv: true).
func (i *Info) BuiltInUV() bool { return i.Options["uv"] }

// AlwaysUV reports a key that requires user verification for every assertion (option alwaysUv: true).
func (i *Info) AlwaysUV() bool { return i.Options["alwaysUv"] }

// CredProtect reports support of the credProtect extension.
func (i *Info) CredProtect() bool { return contains(i.Extensions, "credProtect") }

// PINSet reports a PIN that is set (option clientPin: true).
func (i *Info) PINSet() bool { return i.Options["clientPin"] }

// Suitable is the first check of 07 KS-14c: FIDO_2_0 or a later FIDO_2_x version, the extension hmac-secret, and a
// PIN that is set or built-in verification. No minimum version beyond that: the measurement (MeasureUV) decides.
func (i *Info) Suitable() bool {
	return slices.ContainsFunc(i.Versions, func(v string) bool { return strings.HasPrefix(v, "FIDO_2_") }) &&
		i.HMACSecret() && (i.PINSet() || i.BuiltInUV())
}

// protocol returns the PIN/UV auth protocol to use: 2 when offered, else 1 (CTAP 2.0 keys list none).
func (i *Info) protocol() int {
	if contains(i.PinUvAuthProtocols, 2) {
		return 2
	}
	return 1
}

func contains[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Authenticator is an opened security key: a CTAPHID channel and its authenticatorGetInfo.
type Authenticator struct {
	ch   *channel
	info Info
}

// Open allocates a channel on c and reads authenticatorGetInfo. A device without the CBOR capability (U2F only)
// fails the command and is not a CTAP2 authenticator.
func Open(ctx context.Context, c Conn) (*Authenticator, error) {
	ch, err := openChannel(ctx, c)
	if err != nil {
		return nil, err
	}
	a := &Authenticator{ch: ch}
	if err := a.command(ctx, cmdGetInfo, nil, &a.info, nil); err != nil {
		return nil, err
	}
	if !contains(a.info.Versions, "FIDO_2_0") {
		if !contains(a.info.Versions, "FIDO_2_1") {
			return nil, ErrResponse
		}
	}
	return a, nil
}

// Info returns the authenticator's authenticatorGetInfo.
func (a *Authenticator) Info() Info { return a.info }

// Close closes the device.
func (a *Authenticator) Close() error { return a.ch.c.Close() }

// command sends a CTAP2 command with a CBOR request (nil: no parameters) and decodes the response into resp. A
// status other than CTAP2_OK becomes an error. touch is called when the key waits for user presence (nil: the
// command needs none).
func (a *Authenticator) command(ctx context.Context, cmd byte, req, resp any, touch func()) error {
	msg := []byte{cmd}
	if req != nil {
		b, err := encMode.Marshal(req)
		invariant(err) // the request types are plain structs
		msg = append(msg, b...)
	}
	out, err := a.ch.call(ctx, msg, touch)
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return ErrResponse
	}
	if out[0] != statusOK {
		return statusErr(out[0])
	}
	if err := decMode.Unmarshal(out[1:], resp); err != nil {
		return ErrResponse
	}
	return nil
}

// statusErr maps a CTAP2 status to an error of this package.
func statusErr(s byte) error {
	switch s {
	case statusCredentialExcluded:
		return ErrExcluded
	case statusOperationDenied:
		return ErrDenied
	case statusKeepaliveCancel:
		return context.Canceled
	case statusNoCredentials:
		return ErrNoCredential
	case statusActionTimeout:
		return ErrTimeout
	case statusPINBlocked:
		return ErrPINBlocked
	case statusPINAuthBlocked:
		return ErrPINAuthBlocked
	case statusPINNotSet:
		return ErrNoUV
	case statusPINPolicy:
		return ErrPINPolicy
	case statusUVBlocked:
		return ErrUVBlocked
	}
	return StatusError(s)
}
