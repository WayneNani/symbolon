package autotype

import (
	"context"
	"errors"
	"time"
	"unicode"
	"unicode/utf8"
)

// Keys and pace (TY-6, TY-7).
const (
	// MaxValueRunes is the largest number of code points of one typed value.
	MaxValueRunes = 1024
	// KeyGap is the wait before every key.
	KeyGap = 8 * time.Millisecond
	// KeyTab and KeyReturn are XK_Tab and XK_Return.
	KeyTab    uint32 = 0xff09
	KeyReturn uint32 = 0xff0d
	// unicodeKeysym is the base of the X11 Unicode keysyms.
	unicodeKeysym uint32 = 0x01000000
)

// Runes with keysyms of their own: the line and paragraph separators and Latin-1 (below latin1End).
const (
	lineSep   = ' '
	paraSep   = ' '
	latin1End = 0x100
)

// Errors of Plan.
var (
	// ErrMissing is a value the sequence types that the item does not have, or has empty (TY-5).
	ErrMissing = errors.New("autotype: the item has no value for a token of the sequence")
	// ErrValue is a value that must not be typed (TY-6).
	ErrValue = errors.New("autotype: a value cannot be typed")
	// ErrClosed is returned by a Keyboard whose input session ended (TY-15).
	ErrClosed = errors.New("autotype: the input session was closed")
	// ErrDenied is the user's refusal in the portal's consent dialog (TY-10).
	ErrDenied = errors.New("autotype: the input session was not granted")
	// ErrUnavailable is a desktop session that offers no typing (TY-20).
	ErrUnavailable = errors.New("autotype: typing is not available in this session")
)

// Keysym returns the keysym of a code point (TY-7). Control characters (Cc) and the line and paragraph separators
// have none (TY-6).
func Keysym(r rune) (uint32, bool) {
	if unicode.IsControl(r) {
		return 0, false
	}
	if r == lineSep {
		return 0, false
	}
	if r == paraSep {
		return 0, false
	}
	if r < latin1End {
		return uint32(r), true //nolint:gosec // G115: 0x20…0xff
	}
	return unicodeKeysym + uint32(r), true
}

// keysyms returns the keysyms of a value, or ErrValue (TY-6).
func keysyms(v string) ([]uint32, error) {
	if !utf8.ValidString(v) {
		return nil, ErrValue
	}
	if utf8.RuneCountInString(v) > MaxValueRunes {
		return nil, ErrValue
	}
	out := make([]uint32, 0, len(v))
	for _, r := range v {
		k, ok := Keysym(r)
		if !ok {
			return nil, ErrValue
		}
		out = append(out, k)
	}
	return out, nil
}

// Step is one step of a run: wait, then press and release Key (0: no key). End marks the last step of a token.
type Step struct {
	Wait time.Duration
	Key  uint32
	End  bool
}

// Plan resolves a sequence with the item's values into steps (TY-5…TY-7). Every value is checked before any step
// exists, so a refused plan types nothing (TY-12).
func Plan(q Sequence, values map[Kind]string) ([]Step, error) {
	var steps []Step
	for _, t := range q.tokens {
		keys, err := tokenKeys(t, values)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			steps = append(steps, Step{Wait: KeyGap, Key: k})
		}
		if t.Kind == Delay {
			steps = append(steps, Step{Wait: t.Delay})
		}
		steps[len(steps)-1].End = true
	}
	return steps, nil
}

// tokenKeys returns the keys of one token.
func tokenKeys(t Token, values map[Kind]string) ([]uint32, error) {
	switch t.Kind { //nolint:exhaustive // the value kinds are typed after the switch
	case Tab:
		return []uint32{KeyTab}, nil
	case Enter:
		return []uint32{KeyReturn}, nil
	case Delay:
		return nil, nil
	}
	v := values[t.Kind]
	if v == "" {
		return nil, ErrMissing
	}
	return keysyms(v)
}

// Keyboard sends key events to the focused window (the portal's NotifyKeyboardKeysym).
type Keyboard interface {
	Key(ctx context.Context, keysym uint32, pressed bool) error
}

// Window is the app's own window.
type Window interface {
	// Focused reports whether the app's window has the keyboard focus.
	Focused() bool
}

// Sleep waits for d or until ctx ends.
type Sleep func(ctx context.Context, d time.Duration) error

// Reason says why a run stopped early (TY-15, TY-16).
type Reason string

// Abort reasons. A context cancelled with a Reason as its cause stops the run with that reason.
const (
	ReasonFocus     Reason = "focus"
	ReasonCancelled Reason = "cancelled"
	ReasonLocked    Reason = "locked"
	ReasonKeyboard  Reason = "keyboard"
	ReasonClosed    Reason = "closed"
)

func (r Reason) Error() string { return "autotype: aborted: " + string(r) }

// Result is the outcome of a run: Reason is "" when every step ran; Tokens counts the tokens completed.
type Result struct {
	Reason Reason
	Tokens int
}

// Run types the steps (TY-14, TY-15): before every key the app's window must not have the focus; a cancelled
// context, a focus change or a keyboard error stops the run before the next key, and a pressed key is released.
func Run(ctx context.Context, steps []Step, kb Keyboard, win Window, sleep Sleep) Result {
	done := 0
	for _, st := range steps {
		if err := sleep(ctx, st.Wait); err != nil {
			return Result{Reason: Cause(ctx, err), Tokens: done}
		}
		if err := ctx.Err(); err != nil {
			return Result{Reason: Cause(ctx, err), Tokens: done}
		}
		if win.Focused() {
			return Result{Reason: ReasonFocus, Tokens: done}
		}
		if r := press(ctx, kb, st.Key); r != "" {
			return Result{Reason: r, Tokens: done}
		}
		if st.End {
			done++
		}
	}
	return Result{Tokens: done}
}

// press presses and releases a key (none for 0). The release is sent even when ctx ended meanwhile.
func press(ctx context.Context, kb Keyboard, k uint32) Reason {
	if k == 0 {
		return ""
	}
	if err := kb.Key(ctx, k, true); err != nil {
		return Cause(ctx, err)
	}
	if err := kb.Key(context.WithoutCancel(ctx), k, false); err != nil {
		return Cause(ctx, err)
	}
	return ""
}

// Cause maps the cause of a stop: the Reason a cancelled context carries, a closed session, a plain cancel, else a
// keyboard error.
func Cause(ctx context.Context, err error) Reason {
	var r Reason
	if errors.As(context.Cause(ctx), &r) {
		return r
	}
	if errors.Is(err, ErrClosed) {
		return ReasonClosed
	}
	if ctx.Err() != nil {
		return ReasonCancelled
	}
	return ReasonKeyboard
}
