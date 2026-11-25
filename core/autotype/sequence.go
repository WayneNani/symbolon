// Package autotype is the platform-independent part of Auto-Type (spec/25): the strict sequence grammar (TY-4),
// the check of the typed values and their keysyms (TY-6, TY-7), and a run over an injected keyboard and window with
// the focus check before every key and the abort rules (TY-14, TY-15). It has no I/O: the desktop module supplies the
// RemoteDesktop portal and the app's window (strict package).
package autotype

import (
	"errors"
	"strings"
	"time"
)

// Limits of a sequence (TY-4).
const (
	// Default is the sequence of an item without its own (TY-2).
	Default = "{USERNAME}{TAB}{PASSWORD}{ENTER}"
	// MaxTokens is the largest number of tokens in a sequence.
	MaxTokens = 32
	// MaxBytes is the largest length of a sequence in bytes.
	MaxBytes = 256
	// MaxDelay is the largest single {DELAY:ms}.
	MaxDelay = 5000 * time.Millisecond
	// MaxTotalDelay bounds the sum of the delays of a sequence.
	MaxTotalDelay = 10 * time.Second
	delayPrefix   = "DELAY:"
	maxDelayDigit = 4
)

// Kind is the kind of a token.
type Kind uint8

// Token kinds. The value kinds come first (Username…TOTP).
const (
	Username Kind = iota + 1
	Password
	TOTP
	Tab
	Enter
	Delay
)

// names maps the token names of TY-4 to their kinds; the delay has its own form.
var names = map[string]Kind{
	"USERNAME": Username,
	"PASSWORD": Password,
	"TOTP":     TOTP,
	"TAB":      Tab,
	"ENTER":    Enter,
}

// IsValue reports whether the token types a value of the item.
func (k Kind) IsValue() bool { return k <= TOTP }

// Token is one token of a sequence; Delay is set for Kind Delay only.
type Token struct {
	Kind  Kind
	Delay time.Duration
}

// Sequence is a parsed sequence. Its text is the only spelling of its tokens (TY-4), so String returns the input.
type Sequence struct {
	text   string
	tokens []Token
}

// ErrSyntax is a sequence outside the grammar of TY-4.
var ErrSyntax = errors.New("autotype: invalid sequence")

// Parse parses a sequence strictly (TY-4): 1…32 tokens, at most 256 bytes, no text between tokens, at least one value
// token, delays 1…5000 ms without a leading zero and at most 10 s in total.
func Parse(s string) (Sequence, error) {
	if len(s) > MaxBytes {
		return Sequence{}, ErrSyntax
	}
	var toks []Token
	var total time.Duration
	values := 0
	for rest := s; rest != ""; {
		if len(toks) == MaxTokens {
			return Sequence{}, ErrSyntax
		}
		t, n, err := token(rest)
		if err != nil {
			return Sequence{}, err
		}
		total += t.Delay
		if total > MaxTotalDelay {
			return Sequence{}, ErrSyntax
		}
		if t.Kind.IsValue() {
			values++
		}
		toks = append(toks, t)
		rest = rest[n:]
	}
	if values == 0 {
		return Sequence{}, ErrSyntax // also the empty sequence
	}
	return Sequence{text: s, tokens: toks}, nil
}

// token reads the token at the start of s and returns it with its length.
func token(s string) (Token, int, error) {
	if s[0] != '{' {
		return Token{}, 0, ErrSyntax
	}
	end := strings.IndexByte(s, '}')
	if end < 0 {
		return Token{}, 0, ErrSyntax
	}
	body := s[1:end]
	if k, ok := names[body]; ok {
		return Token{Kind: k}, end + 1, nil
	}
	ms, ok := strings.CutPrefix(body, delayPrefix)
	if !ok {
		return Token{}, 0, ErrSyntax
	}
	d, err := delay(ms)
	if err != nil {
		return Token{}, 0, err
	}
	return Token{Kind: Delay, Delay: d}, end + 1, nil
}

// delay parses the milliseconds of {DELAY:ms}: 1…5000, decimal digits, no leading zero.
func delay(s string) (time.Duration, error) {
	if s == "" {
		return 0, ErrSyntax
	}
	if len(s) > maxDelayDigit {
		return 0, ErrSyntax
	}
	if s[0] == '0' {
		return 0, ErrSyntax
	}
	n := 0
	for i := range len(s) {
		c := s[i]
		if c < '0' {
			return 0, ErrSyntax
		}
		if c > '9' {
			return 0, ErrSyntax
		}
		n = n*10 + int(c-'0')
	}
	d := time.Duration(n) * time.Millisecond
	if d > MaxDelay {
		return 0, ErrSyntax
	}
	return d, nil
}

// String returns the sequence's text.
func (q Sequence) String() string { return q.text }

// Tokens returns a copy of the tokens.
func (q Sequence) Tokens() []Token { return append([]Token(nil), q.tokens...) }

// Needs reports whether the sequence types the value of kind k.
func (q Sequence) Needs(k Kind) bool {
	for _, t := range q.tokens {
		if t.Kind == k {
			return true
		}
	}
	return false
}
