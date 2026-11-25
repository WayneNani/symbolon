package autotype

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	ok := []struct {
		in     string
		tokens []Token
	}{
		{Default, []Token{{Kind: Username}, {Kind: Tab}, {Kind: Password}, {Kind: Enter}}},
		{"{PASSWORD}", []Token{{Kind: Password}}},
		{"{TOTP}{ENTER}", []Token{{Kind: TOTP}, {Kind: Enter}}},
		{"{USERNAME}{DELAY:1}{PASSWORD}", []Token{{Kind: Username}, {Kind: Delay, Delay: time.Millisecond}, {Kind: Password}}},
		{"{DELAY:5000}{DELAY:5000}{TOTP}", []Token{{Kind: Delay, Delay: MaxDelay}, {Kind: Delay, Delay: MaxDelay}, {Kind: TOTP}}},
		{"{USERNAME}{DELAY:250}", []Token{{Kind: Username}, {Kind: Delay, Delay: 250 * time.Millisecond}}},
		{strings.Repeat("{TAB}", 31) + "{TOTP}", append(slices.Repeat([]Token{{Kind: Tab}}, 31), Token{Kind: TOTP})},
		{"{TOTP}{DELAY:9}", []Token{{Kind: TOTP}, {Kind: Delay, Delay: 9 * time.Millisecond}}}, // the highest digit
		// exactly MaxBytes (25·10 + 6 bytes)
		{strings.Repeat("{USERNAME}", 25) + "{TOTP}", append(slices.Repeat([]Token{{Kind: Username}}, 25), Token{Kind: TOTP})},
	}
	for _, c := range ok {
		q, err := Parse(c.in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.in, err)
		}
		if q.String() != c.in {
			t.Fatalf("String() = %q", q.String())
		}
		if !slices.Equal(q.Tokens(), c.tokens) {
			t.Fatalf("Parse(%q) = %v, want %v", c.in, q.Tokens(), c.tokens)
		}
	}
	bad := []string{
		"",                        // empty
		"{TAB}{ENTER}",            // no value
		"{DELAY:10}",              // no value
		"user{PASSWORD}",          // literal text
		"{PASSWORD}x",             // trailing text
		"{PASSWORD} ",             // space
		"{password}",              // lower case
		"{CMD}",                   // unknown name
		"{VKEY 13}",               // unknown name
		"{PASSWORD",               // unbalanced
		"{{PASSWORD}",             // nested
		"{}",                      // empty name
		"{PASSWORD}{DELAY:}",      // no digits
		"{PASSWORD}{DELAY:0}",     // zero
		"{PASSWORD}{DELAY:05}",    // leading zero
		"{PASSWORD}{DELAY:5001}",  // too long a delay
		"{PASSWORD}{DELAY:10000}", // too many digits
		"{PASSWORD}{DELAY:1a}",    // not a digit (above)
		"{PASSWORD}{DELAY:1/}",    // not a digit (below)
		"{PASSWORD}{DELAY:-1}",    // sign
		"{PASSWORD}{DELAY 5}",     // wrong form
		"{PASSWORD}{1000}",        // digits without the DELAY: prefix
		"xPASSWORD}",              // a name after another opening byte (below '{')
		"~PASSWORD}",              // a name after another opening byte (above '{')
		// 2^64 + 1 ms: without the digit limit the int arithmetic wraps to 1 ms
		"{PASSWORD}{DELAY:18446744073709551617}",
		"{DELAY:5000}{DELAY:5000}{DELAY:1}{TOTP}", // more than 10 s in total
		strings.Repeat("{TAB}", 32) + "{TOTP}",    // 33 tokens
		strings.Repeat("{USERNAME}", 26),          // 260 bytes
	}
	for _, in := range bad {
		if _, err := Parse(in); !errors.Is(err, ErrSyntax) {
			t.Fatalf("Parse(%q) = %v, want ErrSyntax", in, err)
		}
	}
}

// TestTokenErrors checks that token reports every rejection itself: a nil error with a zero token would make Parse
// read the same input again until the token limit.
func TestTokenErrors(t *testing.T) {
	for _, in := range []string{"xPASSWORD}", "{PASSWORD", "{CMD}", "{DELAY:0}"} {
		if tok, n, err := token(in); !errors.Is(err, ErrSyntax) || n != 0 || tok != (Token{}) {
			t.Fatalf("token(%q) = %v, %d, %v", in, tok, n, err)
		}
	}
}

// TestParseRejectsWithoutAllocating checks that a sequence whose first token is invalid is rejected at once: Parse
// returns the token's error before it keeps a token (the sequence comes from synced item data).
func TestParseRejectsWithoutAllocating(t *testing.T) {
	for _, in := range []string{"x", "{CMD}", "{DELAY:0}", "{PASSWORD"} {
		if n := testing.AllocsPerRun(5, func() { _, _ = Parse(in) }); n != 0 {
			t.Fatalf("Parse(%q): %v allocations", in, n)
		}
	}
	if n := testing.AllocsPerRun(5, func() { _, _ = Parse("{PASSWORD}") }); n == 0 {
		t.Fatal("a valid sequence keeps its tokens")
	}
}

func TestNeeds(t *testing.T) {
	q, err := Parse("{USERNAME}{TAB}{TOTP}")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[Kind]bool{Username: true, TOTP: true, Tab: true, Password: false, Enter: false} {
		if q.Needs(k) != want {
			t.Fatalf("Needs(%d) = %v", k, !want)
		}
	}
	if !Username.IsValue() || !TOTP.IsValue() || Tab.IsValue() || Delay.IsValue() {
		t.Fatal("IsValue")
	}
}

func TestKeysym(t *testing.T) {
	cases := []struct {
		r    rune
		want uint32
		ok   bool
	}{
		{' ', 0x20, true},
		{'a', 0x61, true},
		{'~', 0x7e, true},
		{' ', 0xa0, true},
		{'ä', 0xe4, true},
		{'ÿ', 0xff, true},
		{'€', 0x010020ac, true},
		{'Ā', 0x01000100, true},
		{'😀', 0x0101f600, true},
		{'\n', 0, false},
		{'\t', 0, false},
		{'\r', 0, false},
		{0, 0, false},
		{0x1b, 0, false},
		{0x7f, 0, false},
		{0x85, 0, false},
		{0x9f, 0, false},
		{' ', 0, false},
		{' ', 0, false},
	}
	for _, c := range cases {
		k, ok := Keysym(c.r)
		if k != c.want || ok != c.ok {
			t.Fatalf("Keysym(%U) = %#x, %v", c.r, k, ok)
		}
	}
}

func mustParse(t *testing.T, s string) Sequence {
	t.Helper()
	q, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestPlan(t *testing.T) {
	values := map[Kind]string{Username: "ab", Password: "ü€", TOTP: "12"}
	steps, err := Plan(mustParse(t, "{USERNAME}{TAB}{PASSWORD}{DELAY:20}{TOTP}{ENTER}"), values)
	if err != nil {
		t.Fatal(err)
	}
	g := KeyGap
	want := []Step{
		{g, 'a', false}, {g, 'b', true},
		{g, KeyTab, true},
		{g, 0xfc, false}, {g, 0x010020ac, true},
		{20 * time.Millisecond, 0, true},
		{g, '1', false}, {g, '2', true},
		{g, KeyReturn, true},
	}
	if !slices.Equal(steps, want) {
		t.Fatalf("Plan = %v", steps)
	}
	bad := []struct {
		values map[Kind]string
		err    error
	}{
		{map[Kind]string{Password: "x"}, ErrMissing},
		{map[Kind]string{Username: "", Password: "x"}, ErrMissing},
		{map[Kind]string{Username: "a\nb", Password: "x"}, ErrValue},
		{map[Kind]string{Username: "a", Password: "x "}, ErrValue},
		{map[Kind]string{Username: "a", Password: "\xff"}, ErrValue},
		{map[Kind]string{Username: strings.Repeat("ä", MaxValueRunes+1), Password: "x"}, ErrValue},
	}
	for _, c := range bad {
		if _, err := Plan(mustParse(t, Default), c.values); !errors.Is(err, c.err) {
			t.Fatalf("Plan(%q) = %v, want %v", c.values, err, c.err)
		}
	}
	if _, err := Plan(mustParse(t, "{USERNAME}"), map[Kind]string{Username: strings.Repeat("ä", MaxValueRunes)}); err != nil {
		t.Fatal(err)
	}
}

// fakeKeyboard records key events; fail makes event number failAt (1-based) fail with err.
type fakeKeyboard struct {
	events []string
	failAt int
	err    error
	onKey  func(n int)
	live   []bool // whether the context was live at each event
}

func (k *fakeKeyboard) Key(ctx context.Context, sym uint32, pressed bool) error {
	n := len(k.events) + 1
	state := "up"
	if pressed {
		state = "down"
	}
	k.events = append(k.events, string(rune(sym))+state)
	k.live = append(k.live, ctx.Err() == nil)
	if k.onKey != nil {
		k.onKey(n)
	}
	if n == k.failAt {
		return k.err
	}
	return nil
}

type fakeWindow struct {
	focusedAt int // the check number (1-based) from which the window has the focus; 0: never
	checks    int
}

func (w *fakeWindow) Focused() bool {
	w.checks++
	return w.focusedAt != 0 && w.checks >= w.focusedAt
}

type sleeps struct {
	waits []time.Duration
	err   error
	fn    func()
}

func (s *sleeps) sleep(_ context.Context, d time.Duration) error {
	s.waits = append(s.waits, d)
	if s.fn != nil {
		s.fn()
	}
	return s.err
}

func plan(t *testing.T) []Step {
	t.Helper()
	steps, err := Plan(mustParse(t, "{USERNAME}{DELAY:5}{PASSWORD}"), map[Kind]string{Username: "ab", Password: "c"})
	if err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestRun(t *testing.T) {
	kb, win, sl := &fakeKeyboard{}, &fakeWindow{}, &sleeps{}
	r := Run(context.Background(), plan(t), kb, win, sl.sleep)
	if r != (Result{Tokens: 3}) {
		t.Fatalf("Run = %+v", r)
	}
	if want := []string{"adown", "aup", "bdown", "bup", "cdown", "cup"}; !slices.Equal(kb.events, want) {
		t.Fatalf("events %v", kb.events)
	}
	if want := []time.Duration{KeyGap, KeyGap, 5 * time.Millisecond, KeyGap}; !slices.Equal(sl.waits, want) {
		t.Fatalf("waits %v", sl.waits)
	}
	if win.checks != 4 {
		t.Fatalf("focus checked %d times", win.checks)
	}
}

func TestRunFocus(t *testing.T) {
	kb, win, sl := &fakeKeyboard{}, &fakeWindow{focusedAt: 2}, &sleeps{}
	r := Run(context.Background(), plan(t), kb, win, sl.sleep)
	if r != (Result{Reason: ReasonFocus}) {
		t.Fatalf("Run = %+v", r)
	}
	if !slices.Equal(kb.events, []string{"adown", "aup"}) {
		t.Fatalf("events %v", kb.events)
	}
	// Focused from the start: nothing is typed (TY-14).
	kb, win = &fakeKeyboard{}, &fakeWindow{focusedAt: 1}
	if r := Run(context.Background(), plan(t), kb, win, sl.sleep); r.Reason != ReasonFocus || len(kb.events) != 0 {
		t.Fatalf("Run = %+v, %v", r, kb.events)
	}
}

func TestRunCancel(t *testing.T) {
	// A cause that is a Reason wins: the lock.
	ctx, cancel := context.WithCancelCause(context.Background())
	kb := &fakeKeyboard{}
	kb.onKey = func(n int) {
		if n == 1 {
			cancel(ReasonLocked)
		}
	}
	sl := &sleeps{}
	r := Run(ctx, plan(t), kb, &fakeWindow{}, func(ctx context.Context, d time.Duration) error {
		_ = sl.sleep(ctx, d)
		return ctx.Err()
	})
	if r != (Result{Reason: ReasonLocked}) {
		t.Fatalf("Run = %+v", r)
	}
	// The pressed key was released with a live context.
	if !slices.Equal(kb.events, []string{"adown", "aup"}) || !kb.live[1] {
		t.Fatalf("events %v live %v", kb.events, kb.live)
	}
	// A plain cancel seen after a sleep that ignored it.
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if r := Run(ctx, plan(t), &fakeKeyboard{}, &fakeWindow{}, (&sleeps{}).sleep); r.Reason != ReasonCancelled {
		t.Fatalf("Run = %+v", r)
	}
	// A sleep that fails without a cancelled context is a keyboard-side failure.
	if r := Run(context.Background(), plan(t), &fakeKeyboard{}, &fakeWindow{}, (&sleeps{err: errors.New("x")}).sleep); r.Reason != ReasonKeyboard {
		t.Fatalf("Run = %+v", r)
	}
}

func TestRunKeyboardErrors(t *testing.T) {
	cases := []struct {
		failAt int
		err    error
		want   Result
		events int
	}{
		{1, ErrClosed, Result{Reason: ReasonClosed}, 1},
		{2, errors.New("portal"), Result{Reason: ReasonKeyboard}, 2},
		{3, errors.New("portal"), Result{Reason: ReasonKeyboard}, 3},
		{5, ErrClosed, Result{Reason: ReasonClosed, Tokens: 2}, 5},
	}
	for _, c := range cases {
		kb := &fakeKeyboard{failAt: c.failAt, err: c.err}
		r := Run(context.Background(), plan(t), kb, &fakeWindow{}, (&sleeps{}).sleep)
		if r != c.want || len(kb.events) != c.events {
			t.Fatalf("failAt %d: %+v, %v", c.failAt, r, kb.events)
		}
	}
	if Reason("x").Error() != "autotype: aborted: x" {
		t.Fatal("Error")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{Default, "{TOTP}", "{USERNAME}{DELAY:250}{PASSWORD}", "{DELAY:0}", "{CMD}", "x", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := Parse(s)
		if err != nil {
			return
		}
		if q.String() != s {
			t.Fatalf("not canonical: %q", s)
		}
		var b strings.Builder
		for _, tok := range q.Tokens() {
			b.WriteString(spell(tok))
		}
		if b.String() != s {
			t.Fatalf("re-encoding %q gave %q", s, b.String())
		}
		if _, err := Plan(q, map[Kind]string{Username: "u", Password: "p", TOTP: "1"}); err != nil {
			t.Fatal(err)
		}
	})
}

// spell writes a token in its only spelling.
func spell(t Token) string {
	for name, k := range names {
		if k == t.Kind {
			return "{" + name + "}"
		}
	}
	return "{DELAY:" + strconv.FormatInt(t.Delay.Milliseconds(), 10) + "}"
}
