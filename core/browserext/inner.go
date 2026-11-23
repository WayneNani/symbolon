package browserext

import (
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/autofill"
)

// Operations of the inner requests (§6).
const (
	OpStatus     = "status"
	OpCandidates = "candidates"
	OpLogin      = "login"
	OpTOTP       = "totp"
	OpSave       = "save"
	OpUpdate     = "update"
	OpUnpair     = "unpair"
)

// Limits of the inner messages (BX-18, BX-24).
const (
	// MaxCandidates is the largest number of candidates in one answer.
	MaxCandidates = 50
	// MaxShown is the length to which titles and user names are cut in candidates.
	MaxShown = 256
	// MaxSecret is the longest user name or password in save and update.
	MaxSecret = 4096
	// MaxTitle is the longest title of a saved login.
	MaxTitle = 200
	// maxItemID bounds an item id (the app's ids are far shorter).
	maxItemID = 128
	// maxOrigin bounds an origin before it is parsed (scheme, 253-byte host, port).
	maxOrigin = 300
)

// Request is a parsed inner request. Target is the validated origin of the operations that name one.
type Request struct {
	Op       string
	Origin   string
	Target   autofill.Target
	ID       string
	Title    string
	Username string
	Password string
}

// requestKeys are the keys of each operation besides "op".
var requestKeys = map[string][]string{
	OpStatus:     {},
	OpCandidates: {"origin"},
	OpLogin:      {"origin", "id"},
	OpTOTP:       {"origin", "id"},
	OpSave:       {"origin", "title", "username", "password"},
	OpUpdate:     {"origin", "id", "password"},
	OpUnpair:     {},
}

// ParseRequest parses an inner request (§6). An origin outside 04 AF-1, a value outside its limits or a key the
// operation does not have is ErrMessage.
func ParseRequest(b []byte) (Request, error) {
	o, _ := parseObject(b, MaxRequest) // nil on error: no operation
	op, _ := o.str("op", 1, 16)
	keys, ok := requestKeys[op]
	if !ok {
		return Request{}, ErrMessage
	}
	if err := o.exact(append([]string{"op"}, keys...)...); err != nil {
		return Request{}, err
	}
	r := Request{Op: op}
	for _, k := range keys {
		if err := r.set(o, k); err != nil {
			return Request{}, err
		}
	}
	return r, nil
}

// set reads key k of a request whose keys are already checked.
func (r *Request) set(o object, k string) error {
	var err error
	switch k {
	case "origin":
		r.Origin, _ = o.str(k, 1, maxOrigin) // "" on error, which is no target either
		r.Target, err = autofill.Web(r.Origin)
	case "id":
		r.ID, err = o.str(k, 1, maxItemID)
	case "title":
		r.Title, err = o.str(k, 1, MaxTitle)
	case "username":
		r.Username, err = o.str(k, 0, MaxSecret)
	default: // "password"
		r.Password, err = o.str(k, 1, MaxSecret)
	}
	if err != nil {
		return ErrMessage
	}
	return nil
}

// Marshal encodes a request with exactly the keys of its operation (the extension's encoder; used in tests and
// the harness).
func (r Request) Marshal() []byte {
	m := map[string]string{"op": r.Op}
	for _, k := range requestKeys[r.Op] {
		m[k] = r.value(k)
	}
	return marshal(m)
}

func (r Request) value(k string) string {
	switch k {
	case "origin":
		return r.Origin
	case "id":
		return r.ID
	case "title":
		return r.Title
	case "username":
		return r.Username
	}
	return r.Password
}

// Error codes of inner answers (§6).
const (
	AnswerLocked      = "locked"
	AnswerNotFound    = "not-found"
	AnswerInvalid     = "invalid"
	AnswerRate        = "rate"
	AnswerUnavailable = "unavailable"
	AnswerIntegrity   = "integrity"
	AnswerWithheld    = "withheld"
	AnswerUnknown     = "unknown"
)

// Candidate is one login of a candidates answer: no secret (BX-23).
type Candidate struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Username string `json:"username"`
	TOTP     bool   `json:"totp"`
}

type okAnswer struct {
	OK any `json:"ok"`
}

// ErrorAnswer returns the inner answer {"error": code}.
func ErrorAnswer(code string) []byte {
	return marshal(struct {
		Error string `json:"error"`
	}{code})
}

// EmptyAnswer is {"ok": {}} (status, unpair).
func EmptyAnswer() []byte { return marshal(okAnswer{struct{}{}}) }

// CandidatesAnswer returns the answer of candidates (BX-18, BX-23): at most MaxCandidates items, titles and user
// names cut to MaxShown bytes, and only as many items as fit into MaxAnswer.
func CandidatesAnswer(items []Candidate) []byte {
	items = items[:min(len(items), MaxCandidates)]
	out := make([]Candidate, 0, len(items))
	for _, c := range items {
		c.Title, c.Username = cut(c.Title), cut(c.Username)
		out = append(out, c)
	}
	for {
		b := marshal(okAnswer{struct {
			Items []Candidate `json:"items"`
		}{out}})
		if len(b) <= MaxAnswer {
			return b
		}
		out = out[:len(out)-1]
	}
}

// cut shortens s to at most MaxShown bytes at a character boundary.
func cut(s string) string {
	if len(s) <= MaxShown {
		return s
	}
	n := MaxShown
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// LoginAnswer returns the answer of login, or ErrMessage if it would exceed MaxAnswer (BX-18).
func LoginAnswer(username, password string) ([]byte, error) {
	b := marshal(okAnswer{struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{username, password}})
	if len(b) > MaxAnswer {
		return nil, ErrMessage
	}
	return b, nil
}

// TOTPAnswer returns the answer of totp: the current code and its remaining seconds.
func TOTPAnswer(code string, validFor uint64) []byte {
	return marshal(okAnswer{struct {
		Code     string `json:"code"`
		ValidFor uint64 `json:"validFor"`
	}{code, validFor}})
}

// SaveAnswer returns the answer of save: the id of the new login.
func SaveAnswer(id string) []byte {
	return marshal(okAnswer{struct {
		ID string `json:"id"`
	}{id}})
}

// UpdateAnswer returns the answer of update.
func UpdateAnswer(changed bool) []byte {
	return marshal(okAnswer{struct {
		Changed bool `json:"changed"`
	}{changed}})
}
