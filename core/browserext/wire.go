package browserext

import (
	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of spec 14 (BX-2, BX-4, BX-18).
const (
	// MaxFrame is the largest native-messaging message and socket frame.
	MaxFrame = 64 << 10
	// MaxRequest is the largest inner request (JSON inside a req box).
	MaxRequest = 16 << 10
	// MaxAnswer is the largest inner answer (JSON inside a res box).
	MaxAnswer = 32 << 10
	// maxBrowser bounds the display name of the browser in attach.
	maxBrowser = 512
)

// Types of the outer messages (§5).
const (
	TPairCommit = "pair-commit"
	TPairReveal = "pair-reveal"
	THello      = "hello"
	TReq        = "req"
	TWake       = "wake"
	TPairKeys   = "pair-keys"
	TPairDone   = "pair-done"
	THelloOK    = "hello-ok"
	TRes        = "res"
	TAwake      = "awake"
	TError      = "error"
	TAttach     = "attach"
)

// Error codes of the outer error message (§5).
const (
	CodeLocked   = "locked"
	CodeUnpaired = "unpaired"
	CodeBusy     = "busy"
	CodeRate     = "rate"
	CodeDenied   = "denied"
	CodeInvalid  = "invalid"
	CodeNoApp    = "no-app"
)

// Outer is one outer message. Only the fields of its type are set.
type Outer struct {
	T       string
	Commit  []byte
	PK      []byte
	Nonce   []byte
	ID      []byte
	MAC     []byte
	C       uint64
	Box     []byte
	Code    string
	Caller  string
	Browser string
}

// Box sizes: CAEAD-GCM overhead plus the inner limit.
const (
	minBox    = crypto.GCMOverhead
	maxReqBox = crypto.GCMOverhead + MaxRequest
	maxResBox = crypto.GCMOverhead + MaxAnswer
)

// outerCodes are the error codes an app may send.
var outerCodes = map[string]bool{CodeLocked: true, CodeUnpaired: true, CodeBusy: true, CodeRate: true,
	CodeDenied: true, CodeInvalid: true, CodeNoApp: true}

// ParseFromExtension parses a message of the extension's direction (pair-commit, pair-reveal, hello, req, wake).
func ParseFromExtension(b []byte) (Outer, error) {
	o, t := parseOuter(b)
	switch t {
	case TPairCommit:
		return parsePairCommit(o)
	case TPairReveal:
		return parseKeyNonce(o, TPairReveal)
	case THello:
		return parseHello(o)
	case TReq:
		return parseBoxed(o, TReq, maxReqBox)
	case TWake:
		return parseWake(o)
	}
	return Outer{}, ErrMessage
}

// ParseFromApp parses a message of the app's direction (pair-keys, pair-done, hello-ok, res, awake, error).
func ParseFromApp(b []byte) (Outer, error) {
	o, t := parseOuter(b)
	switch t {
	case TPairKeys:
		return parseKeyNonce(o, TPairKeys)
	case TPairDone:
		return parsePairDone(o)
	case THelloOK:
		return parseHelloOK(o)
	case TRes:
		return parseBoxed(o, TRes, maxResBox)
	case TAwake:
		return Outer{T: TAwake}, o.exact("t")
	case TError:
		return parseError(o)
	}
	return Outer{}, ErrMessage
}

// ParseAttach parses the host's first frame to the app (BX-4).
func ParseAttach(b []byte) (Outer, error) {
	o, t := parseOuter(b)
	if t != TAttach {
		return Outer{}, ErrMessage
	}
	if err := o.exact("t", "v", "caller", "browser"); err != nil {
		return Outer{}, err
	}
	if err := version(o); err != nil {
		return Outer{}, err
	}
	caller, err := o.str("caller", 1, crypto.MaxExtCaller)
	if err != nil {
		return Outer{}, err
	}
	if _, err := BrowserOf(caller); err != nil {
		return Outer{}, err
	}
	browser, err := o.str("browser", 0, maxBrowser)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: TAttach, Caller: caller, Browser: browser}, nil
}

// parseOuter returns the object and its type; an invalid object has no type (""), which every caller refuses.
func parseOuter(b []byte) (object, string) {
	o, _ := parseObject(b, MaxFrame) // nil on error
	t, _ := o.str("t", 1, 16)
	return o, t
}

func version(o object) error {
	_, err := o.num("v", 1, 1)
	return err
}

func parsePairCommit(o object) (Outer, error) {
	if err := o.exact("t", "v", "commit"); err != nil {
		return Outer{}, err
	}
	if err := version(o); err != nil {
		return Outer{}, err
	}
	c, err := o.bytesOf("commit", crypto.HashSize, crypto.HashSize)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: TPairCommit, Commit: c}, nil
}

func parseKeyNonce(o object, t string) (Outer, error) {
	if err := o.exact("t", "pk", "nonce"); err != nil {
		return Outer{}, err
	}
	pk, err := o.bytesOf("pk", crypto.ExtKeySize, crypto.ExtKeySize)
	if err != nil {
		return Outer{}, err
	}
	n, err := o.bytesOf("nonce", crypto.ExtNonceSize, crypto.ExtNonceSize)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: t, PK: pk, Nonce: n}, nil
}

func parseHello(o object) (Outer, error) {
	if err := o.exact("t", "v", "id", "nonce"); err != nil {
		return Outer{}, err
	}
	if err := version(o); err != nil {
		return Outer{}, err
	}
	id, err := o.bytesOf("id", crypto.ExtIDSize, crypto.ExtIDSize)
	if err != nil {
		return Outer{}, err
	}
	n, err := o.bytesOf("nonce", crypto.ExtNonceSize, crypto.ExtNonceSize)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: THello, ID: id, Nonce: n}, nil
}

func parseBoxed(o object, t string, max int) (Outer, error) {
	if err := o.exact("t", "c", "box"); err != nil {
		return Outer{}, err
	}
	c, err := o.num("c", 1, maxSafe)
	if err != nil {
		return Outer{}, err
	}
	box, err := o.bytesOf("box", minBox, max)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: t, C: c, Box: box}, nil
}

// parseWake parses the message that asks a locked app to unlock. It says nothing about why (BX-47).
func parseWake(o object) (Outer, error) {
	if err := o.exact("t", "v"); err != nil {
		return Outer{}, err
	}
	return Outer{T: TWake}, version(o)
}

func parsePairDone(o object) (Outer, error) {
	if err := o.exact("t", "id", "mac"); err != nil {
		return Outer{}, err
	}
	id, err := o.bytesOf("id", crypto.ExtIDSize, crypto.ExtIDSize)
	if err != nil {
		return Outer{}, err
	}
	mac, err := o.bytesOf("mac", crypto.MACSize, crypto.MACSize)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: TPairDone, ID: id, MAC: mac}, nil
}

func parseHelloOK(o object) (Outer, error) {
	if err := o.exact("t", "nonce"); err != nil {
		return Outer{}, err
	}
	n, err := o.bytesOf("nonce", crypto.ExtNonceSize, crypto.ExtNonceSize)
	if err != nil {
		return Outer{}, err
	}
	return Outer{T: THelloOK, Nonce: n}, nil
}

func parseError(o object) (Outer, error) {
	if err := o.exact("t", "code"); err != nil {
		return Outer{}, err
	}
	code, _ := o["code"].(string)
	if !outerCodes[code] {
		return Outer{}, ErrMessage
	}
	return Outer{T: TError, Code: code}, nil
}

// Marshal encodes the message with exactly the keys of its type.
func (m Outer) Marshal() []byte {
	switch m.T {
	case TPairCommit:
		return marshal(struct {
			T      string `json:"t"`
			V      int    `json:"v"`
			Commit string `json:"commit"`
		}{m.T, 1, b64(m.Commit)})
	case TPairReveal, TPairKeys:
		return marshal(struct {
			T     string `json:"t"`
			PK    string `json:"pk"`
			Nonce string `json:"nonce"`
		}{m.T, b64(m.PK), b64(m.Nonce)})
	case THello:
		return marshal(struct {
			T     string `json:"t"`
			V     int    `json:"v"`
			ID    string `json:"id"`
			Nonce string `json:"nonce"`
		}{m.T, 1, b64(m.ID), b64(m.Nonce)})
	case TReq, TRes:
		return marshal(struct {
			T   string `json:"t"`
			C   uint64 `json:"c"`
			Box string `json:"box"`
		}{m.T, m.C, b64(m.Box)})
	case TPairDone:
		return marshal(struct {
			T   string `json:"t"`
			ID  string `json:"id"`
			MAC string `json:"mac"`
		}{m.T, b64(m.ID), b64(m.MAC)})
	case THelloOK:
		return marshal(struct {
			T     string `json:"t"`
			Nonce string `json:"nonce"`
		}{m.T, b64(m.Nonce)})
	case TWake:
		return marshal(struct {
			T string `json:"t"`
			V int    `json:"v"`
		}{m.T, 1})
	case TAwake:
		return marshal(struct {
			T string `json:"t"`
		}{m.T})
	case TAttach:
		return marshal(struct {
			T       string `json:"t"`
			V       int    `json:"v"`
			Caller  string `json:"caller"`
			Browser string `json:"browser"`
		}{m.T, 1, m.Caller, m.Browser})
	}
	return marshal(struct {
		T    string `json:"t"`
		Code string `json:"code"`
	}{TError, m.Code})
}

// ErrorMessage returns the outer error message with code.
func ErrorMessage(code string) Outer { return Outer{T: TError, Code: code} }
