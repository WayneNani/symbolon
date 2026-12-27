package ctap

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/crypto"
)

// authenticatorCredentialManagement (CTAP 2.1 §6.8): only the subcommands that read (05 SK-6a, 27 HB-7).
const (
	cmdCredMgmt = 0x0a
	// cmdCredMgmtPrototype is the same command of keys before CTAP 2.1 (option credentialMgmtPreview).
	cmdCredMgmtPrototype = 0x41

	credMgmtRPs      = 0x02
	credMgmtNextRP   = 0x03
	credMgmtCreds    = 0x04
	credMgmtNextCred = 0x05

	permCredMgmt = 0x04
	// maxResidents bounds the passkeys of one key; what the key says about their number is not trusted.
	maxResidents = 1024
)

// Resident is a passkey that is stored on a security key (a discoverable credential). RPID and User are what the key says and
// may be truncated; RPIDHash names the website exactly.
type Resident struct {
	RPID     string
	RPIDHash [sha256.Size]byte
	User     string
}

// Residents lists the passkeys that are stored on a (05 SK-6a). It asks for the PIN and needs no touch. The key does not list
// credentials that are not stored on it (second factors): nobody can ask it for those.
func Residents(ctx context.Context, a *Authenticator, p Prompt) ([]Resident, error) {
	cmd, err := a.info.credMgmt()
	if err != nil {
		return nil, err
	}
	if !a.info.PINSet() {
		return nil, ErrNoUV
	}
	s := NewSession(a, RP{}, p) // no RP ID: the token is for all of them
	defer s.Close()
	uv, err := s.pinToken(ctx, permCredMgmt)
	if err != nil {
		return nil, err
	}
	defer uv.token.Wipe()
	l := lister{a: a, cmd: cmd, uv: uv}
	rps, err := l.list(ctx, credMgmtRPs, nil, func(r *credMgmtResp) int { return r.TotalRPs })
	if err != nil {
		return nil, err
	}
	var out []Resident
	for _, rp := range rps {
		if len(rp.RPIDHash) != sha256.Size {
			return nil, ErrResponse
		}
		creds, err := l.list(ctx, credMgmtCreds, rp.RPIDHash, func(r *credMgmtResp) int { return r.TotalCreds })
		if err != nil {
			return nil, err
		}
		for _, c := range creds {
			out = append(out, Resident{RPID: string(rp.RP.ID), RPIDHash: [sha256.Size]byte(rp.RPIDHash), User: c.User.label()})
		}
		if len(out) > maxResidents {
			return nil, ErrResponse
		}
	}
	return out, nil
}

// credMgmt returns the command byte of credential management.
func (i *Info) credMgmt() (byte, error) {
	if i.Options["credMgmt"] {
		return cmdCredMgmt, nil
	}
	if i.Options["credentialMgmtPreview"] {
		return cmdCredMgmtPrototype, nil
	}
	return 0, ErrNoCredMgmt
}

type credMgmtReq struct {
	SubCommand     byte            `cbor:"1,keyasint"`
	Params         cbor.RawMessage `cbor:"2,keyasint,omitempty"`
	Protocol       int             `cbor:"3,keyasint,omitempty"`
	PinUvAuthParam []byte          `cbor:"4,keyasint,omitempty"`
}

type credMgmtParams struct {
	RPIDHash []byte `cbor:"1,keyasint"`
}

type credMgmtResp struct {
	RP struct {
		ID keyText `cbor:"id"`
	} `cbor:"3,keyasint"`
	RPIDHash   []byte       `cbor:"4,keyasint"`
	TotalRPs   int          `cbor:"5,keyasint"`
	User       residentUser `cbor:"6,keyasint"`
	TotalCreds int          `cbor:"9,keyasint"`
}

type residentUser struct {
	Name        keyText `cbor:"name"`
	DisplayName keyText `cbor:"displayName"`
}

func (u residentUser) label() string {
	if u.Name != "" {
		return string(u.Name)
	}
	return string(u.DisplayName)
}

// keyText is text of a key that may have cut it in the middle of a character (CTAP 2.1 §6.1.2).
type keyText string

var cutMode = mustMode(cbor.DecOptions{UTF8: cbor.UTF8DecodeInvalid}.DecMode())

// UnmarshalCBOR drops the bytes that are no character.
func (t *keyText) UnmarshalCBOR(b []byte) error {
	var s string
	if err := cutMode.Unmarshal(b, &s); err != nil {
		return err
	}
	*t = keyText(strings.ToValidUTF8(s, ""))
	return nil
}

// lister reads the lists of credential management.
type lister struct {
	a   *Authenticator
	cmd byte
	uv  *uvAuth
}

// list sends the subcommand begin (with rpIDHash, if any) and then the next one until all entries are there; total reads their
// number from the first.
func (l lister) list(ctx context.Context, begin byte, rpIDHash []byte, total func(*credMgmtResp) int) ([]credMgmtResp, error) {
	req := credMgmtReq{SubCommand: begin, Protocol: l.uv.proto}
	if rpIDHash != nil {
		b, err := encMode.Marshal(credMgmtParams{RPIDHash: rpIDHash})
		invariant(err) // a plain struct
		req.Params = b
	}
	param, err := crypto.CTAPAuthenticate(l.uv.proto, l.uv.token, append([]byte{begin}, req.Params...))
	invariant(err) // the token was checked by pinToken
	req.PinUvAuthParam = param
	var first credMgmtResp
	err = l.a.command(ctx, l.cmd, req, &first, nil)
	if errors.Is(err, ErrNoCredential) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n := total(&first)
	if n > maxResidents {
		return nil, ErrResponse
	}
	if n < 1 {
		return nil, nil // some keys count none instead of answering that there are none
	}
	out := []credMgmtResp{first}
	for len(out) < n {
		var next credMgmtResp
		if err := l.a.command(ctx, l.cmd, credMgmtReq{SubCommand: begin + 1}, &next, nil); err != nil {
			return nil, err
		}
		out = append(out, next)
	}
	return out, nil
}
