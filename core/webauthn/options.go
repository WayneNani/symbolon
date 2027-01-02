// Package webauthn is the authenticator side of the passkeys in login items (spec/29): it reads the options of a page
// (the JSON forms of WebAuthn Level 3 §5.1.8, §5.1.9), checks the RP ID against the origin, and builds the client data,
// the authenticator data and the responses. It is a strict package without I/O; the private keys stay in core/crypto
// (PA-3), and the caller decides whether the user confirmed and was verified (PA-4, PA-5).
//
// The sign-in to the Symbolon server with a security key is internal/ctap, not this package.
package webauthn

import (
	"encoding/base64"
	"encoding/json/v2"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/text"
)

// Error is the type of the sentinel errors of this package. Messages never contain values of a request.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

const (
	// ErrOptions reports options that are not the JSON of WebAuthn Level 3 or exceed a limit.
	ErrOptions Error = "webauthn: invalid options"
	// ErrElsewhere reports a valid request that is meant for another authenticator (PA-2).
	ErrElsewhere Error = "webauthn: the request is for another authenticator"
	// ErrSite reports an origin or RP ID outside PA-7.
	ErrSite Error = "webauthn: the relying party does not belong to the origin"
)

// MaxOptions bounds the options of one request.
const MaxOptions = 16 << 10

// Values of userVerification; a page that names none or an unknown one gets Preferred (WebAuthn §5.8.6).
const (
	Required    = "required"
	Preferred   = "preferred"
	Discouraged = "discouraged"
)

// algES256 is the COSE algorithm of new passkeys.
const algES256 = -7

const publicKey = "public-key"

// Creation is what Symbolon uses of PublicKeyCredentialCreationOptionsJSON.
type Creation struct {
	RPID         string // as the page gave it, "" if absent (NewSite)
	Challenge    []byte
	UserHandle   []byte
	UserName     string // in NFC, cut to items.MaxUserName bytes
	Verification string
	Exclude      [][]byte
	credProps    bool
}

// Request is what Symbolon uses of PublicKeyCredentialRequestOptionsJSON. An empty Allow admits every credential.
type Request struct {
	RPID         string
	Challenge    []byte
	Verification string
	Allow        [][]byte
}

// b64url is a byte string, unpadded base64url in JSON.
type b64url []byte

func (b b64url) MarshalText() ([]byte, error) {
	return base64.RawURLEncoding.AppendEncode(nil, b), nil
}

func (b *b64url) UnmarshalText(s []byte) error {
	v, err := base64.RawURLEncoding.Strict().AppendDecode(nil, s)
	*b = v
	return err
}

type descriptor struct {
	Type string `json:"type"`
	ID   b64url `json:"id"`
}

type creationJSON struct {
	RP struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID   b64url `json:"id"`
		Name string `json:"name"`
	} `json:"user"`
	Challenge b64url `json:"challenge"`
	Params    []struct {
		Type string `json:"type"`
		Alg  int64  `json:"alg"`
	} `json:"pubKeyCredParams"`
	Exclude   []descriptor `json:"excludeCredentials"`
	Selection struct {
		Attachment   string `json:"authenticatorAttachment"`
		Verification string `json:"userVerification"`
	} `json:"authenticatorSelection"`
	Hints      []string `json:"hints"`
	Extensions struct {
		CredProps bool      `json:"credProps"`
		PRF       *struct{} `json:"prf"`
		LargeBlob struct {
			Support string `json:"support"`
		} `json:"largeBlob"`
	} `json:"extensions"`
}

type requestJSON struct {
	RPID         string       `json:"rpId"`
	Challenge    b64url       `json:"challenge"`
	Allow        []descriptor `json:"allowCredentials"`
	Verification string       `json:"userVerification"`
	Hints        []string     `json:"hints"`
}

// ParseCreation reads the options of navigator.credentials.create: ErrOptions if they are malformed, ErrElsewhere if
// another authenticator has to serve them (PA-2).
func ParseCreation(options []byte) (*Creation, error) {
	var j creationJSON
	if err := decode(options, &j); err != nil {
		return nil, err
	}
	if len(j.Challenge) == 0 {
		return nil, ErrOptions
	}
	if len(j.User.ID) == 0 {
		return nil, ErrOptions
	}
	if len(j.User.ID) > items.MaxUserHandle {
		return nil, ErrOptions
	}
	if !j.ours() {
		return nil, ErrElsewhere
	}
	name, _ := text.NFC(j.User.Name) // the JSON decoder refused invalid UTF-8
	return &Creation{RPID: j.RP.ID, Challenge: j.Challenge, UserHandle: j.User.ID, UserName: cut(name, items.MaxUserName),
		Verification: verification(j.Selection.Verification), Exclude: ids(j.Exclude),
		credProps: j.Extensions.CredProps}, nil
}

// ParseRequest reads the options of navigator.credentials.get, with the errors of ParseCreation.
func ParseRequest(options []byte) (*Request, error) {
	var j requestJSON
	if err := decode(options, &j); err != nil {
		return nil, err
	}
	if len(j.Challenge) == 0 {
		return nil, ErrOptions
	}
	if !platform(j.Hints, "") {
		return nil, ErrElsewhere
	}
	return &Request{RPID: j.RPID, Challenge: j.Challenge, Verification: verification(j.Verification),
		Allow: ids(j.Allow)}, nil
}

// decode reads strict JSON: names match exactly, a duplicate name or invalid UTF-8 is an error; unknown members are
// ignored, as WebAuthn asks for.
func decode(options []byte, v any) error {
	if len(options) <= MaxOptions {
		if json.Unmarshal(options, v) == nil {
			return nil
		}
	}
	return ErrOptions
}

// ours reports whether this authenticator can create what the options ask for (PA-2).
func (j *creationJSON) ours() bool {
	if j.Extensions.PRF != nil {
		return false
	}
	if j.Extensions.LargeBlob.Support == Required {
		return false
	}
	if !platform(j.Hints, j.Selection.Attachment) {
		return false
	}
	for _, p := range j.Params {
		if p.Type != publicKey {
			continue
		}
		if p.Alg == algES256 {
			return true
		}
	}
	return len(j.Params) == 0 // no list means the defaults, ES256 and RS256
}

// platform reports whether the first known hint, or without one the attachment, leaves the request to an
// authenticator on this device.
func platform(hints []string, attachment string) bool {
	for _, h := range hints {
		switch h {
		case "security-key", "hybrid":
			return false
		case "client-device":
			return true
		}
	}
	return attachment != "cross-platform"
}

func verification(s string) string {
	switch s {
	case Required, Discouraged:
		return s
	}
	return Preferred
}

// ids returns the credential ids of the descriptors; other types than public-key are ignored.
func ids(list []descriptor) [][]byte {
	var out [][]byte
	for _, d := range list {
		if d.Type == publicKey {
			out = append(out, d.ID)
		}
	}
	return out
}

// cut returns the longest prefix of s of at most limit bytes that ends at a character boundary.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
