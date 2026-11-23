package health

import (
	"math"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

const eps = 1e-9

func near(a, b float64) bool {
	if math.IsInf(b, 1) {
		return math.IsInf(a, 1)
	}
	return math.Abs(a-b) < eps
}

func lg(x float64) float64 { return math.Log2(x) }

func TestClassOf(t *testing.T) { // HE-8, boundaries of every range
	tests := []struct {
		r    rune
		want int
	}{
		{'a', classLower}, {'z', classLower}, {'`', classSymbol}, {'{', classSymbol},
		{'A', classUpper}, {'Z', classUpper}, {'@', classSymbol}, {'[', classSymbol},
		{'0', classDigit}, {'9', classDigit}, {'/', classSymbol}, {':', classSymbol},
		{' ', classSymbol}, {'~', classSymbol}, {0x1f, classOther}, {0x7f, classOther}, {'ä', classOther},
	}
	for _, tc := range tests {
		if got := classOf(tc.r); got != tc.want {
			t.Errorf("classOf(%q) = %d, want %d", tc.r, got, tc.want)
		}
	}
}

func TestBetween(t *testing.T) {
	for _, tc := range []struct {
		v    byte
		want bool
	}{{'b', false}, {'c', true}, {'e', true}, {'f', false}} {
		if between(tc.v, 'c', 'e') != tc.want {
			t.Errorf("between(%q)", tc.v)
		}
	}
}

func TestBrute(t *testing.T) {
	tests := []struct {
		s    string
		want float64
	}{
		{"a", lg(26)}, {"aA", 2 * lg(52)}, {"a1", 2 * lg(36)}, {"a!", 2 * lg(59)}, {"aä", 2 * lg(126)},
		{"aA1!ä", 5 * lg(195)}, {"77", 2 * lg(10)},
	}
	for _, tc := range tests {
		if got := brute([]rune(tc.s)); !near(got, tc.want) {
			t.Errorf("brute(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

func TestPatterns(t *testing.T) { // HE-9: every pattern with its boundaries
	kb := lg(86)
	tests := []struct {
		name string
		f    func([]rune) float64
		s    string
		want float64
	}{
		{"repeat short", repeat, "aa", inf},
		{"repeat 3", repeat, "aaa", lg(26) + lg(3)},
		{"repeat digits", repeat, "1111", lg(10) + lg(4)},
		{"repeat symbol", repeat, "!!!", lg(33) + lg(3)},
		{"repeat broken end", repeat, "aab", inf},
		{"repeat broken start", repeat, "baa", inf},
		{"sequence short", sequence, "ab", inf},
		{"sequence up", sequence, "abc", lg(26) + 1 + lg(3)},
		{"sequence down", sequence, "cba", lg(26) + 1 + lg(3)},
		{"sequence upper", sequence, "XYZ", lg(26) + 1 + lg(3)},
		{"sequence digits", sequence, "7890", inf},
		{"sequence digits up", sequence, "6789", lg(10) + 1 + lg(4)},
		{"sequence digits down", sequence, "321", lg(10) + 1 + lg(3)},
		{"sequence step 2", sequence, "ace", inf},
		{"sequence step 0", sequence, "aaa", inf},
		{"sequence step changes", sequence, "abd", inf},
		{"sequence direction changes", sequence, "aba", inf},
		{"sequence symbols", sequence, "!\"#", inf},
		{"sequence other", sequence, "äåæ", inf},
		{"sequence leaves digits", sequence, "89:", inf},
		{"sequence leaves upper", sequence, "YZ[", inf},
		{"keyboard short", keyboard, "qwe", inf},
		{"keyboard", keyboard, "qwer", kb + lg(4)},
		{"keyboard upper", keyboard, "QWER", kb + lg(4) + 1},
		{"keyboard first upper", keyboard, "Qwer", kb + lg(4) + 1},
		{"keyboard mixed", keyboard, "qWer", kb + lg(4) + 4},
		{"keyboard reverse", keyboard, "trewq", kb + lg(5)},
		{"keyboard german", keyboard, "rtzu", kb + lg(4)},
		{"keyboard german bottom", keyboard, "yxcvb", kb + lg(5)},
		{"keyboard middle", keyboard, "lkjh", kb + lg(4)},
		{"keyboard bottom reverse", keyboard, "mnbv", kb + lg(4)},
		{"keyboard not adjacent", keyboard, "qwas", inf},
		{"year short", year, "190", inf},
		{"year long", year, "19000", inf},
		{"year before", year, "1899", inf},
		{"year first", year, "1900", lg(200)},
		{"year last", year, "2099", lg(200)},
		{"year after", year, "2100", inf},
		{"year letters", year, "19a0", inf},
		{"year leading zero", year, "01999", inf},
		{"year colon", year, "1:00", inf},
		{"word", word, "password", 0},
		{"word rank 2", word, "123456", 1},
		{"word first upper", word, "Password", 1},
		{"word all upper", word, "PASSWORD", 1},
		{"word two upper", word, "PassWord", 8},
		{"word one inner upper", word, "pAssword", 8},
		{"word leet", word, "p@ssw0rd", 1},
		{"word leet upper", word, "P@SSW0RD", 2},
		{"word unknown", word, "xyzzy", inf},
		{"word leet unknown", word, "xyz3y", inf},
	}
	for _, tc := range tests {
		if got := tc.f([]rune(tc.s)); !near(got, tc.want) {
			t.Errorf("%s: %q = %v, want %v", tc.name, tc.s, got, tc.want)
		}
	}
}

func TestCaps(t *testing.T) {
	tests := []struct {
		s    string
		want float64
	}{
		{"", 0}, {"123", 0}, {"abc", 0}, {"Abc", 1}, {"ABC", 1}, {"1Abc", 1}, {"aBc", 3}, {"ABc", 3}, {"1aBc", 3},
		{"A", 1}, {"aBC", 3}, {"ABcd", 4}, {"ABCd", 4}, {"a1B", 2},
	}
	for _, tc := range tests {
		if got := caps([]rune(tc.s)); got != tc.want {
			t.Errorf("caps(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

func TestEstimate(t *testing.T) { // HE-10: dynamic programming over the segments
	summer := float64(wordRank["summer"])
	tests := []struct {
		pw   string
		want float64
	}{
		{"", 0},
		{"a", lg(26)},
		{"password", 0},
		{"passwordpassword", 2},
		{"Summer2024!", lg(summer) + 1 + 2 + lg(200) + 2 + lg(33)},
		{"aaaa", lg(26) + lg(4)},
		{"abcdefgh", lg(26) + 1 + 3},
		{"qwertyui", lg(86) + 3},
		{"aB", 2*lg(26) + 2},
		{"x!", lg(26) + lg(33) + 2},
		{strings.Repeat("a", 64), lg(26) + lg(64)},
		{strings.Repeat("a", 100), lg(26) + lg(64)},
		{strings.Repeat("pAssword", 5) + "password", 50},
	}
	for _, tc := range tests {
		if got := Estimate(tc.pw); !near(got, tc.want) {
			t.Errorf("Estimate(%q) = %v, want %v", tc.pw, got, tc.want)
		}
	}
}

func TestVerdict(t *testing.T) { // HE-11
	exactly50 := strings.Repeat("pAssword", 5) + "password"
	tests := []struct {
		pw   string
		bits int
		weak bool
	}{
		{"", 0, true},
		{"aB3$xY7!", 49, true},
		{exactly50, 50, false},
		{"kG8!vR2@pQ", 62, false},
	}
	for _, tc := range tests {
		if got := Bits(tc.pw); got != tc.bits {
			t.Errorf("Bits(%q) = %d, want %d", tc.pw, got, tc.bits)
		}
		if got := Weak(tc.pw); got != tc.weak {
			t.Errorf("Weak(%q) = %v", tc.pw, got)
		}
	}
}

func TestWords(t *testing.T) { // the list rules of words.go
	if len(wordRank) != len(words) {
		t.Fatal("duplicate words")
	}
	for i, w := range words {
		if wordRank[w] != i+1 {
			t.Errorf("rank of %q", w)
		}
		if len(w) < 3 || len(w) > 16 {
			t.Errorf("length of %q", w)
		}
		for _, r := range w {
			if classOf(r) != classLower && classOf(r) != classDigit {
				t.Errorf("%q is not lower-case ASCII letters and digits", w)
			}
		}
	}
}

// TestEstimateProperties: the estimate is between 0 and brute force over the whole (cut) password, depends only on
// the first MaxEstimate code points, and never exceeds the brute force of a split into two halves plus the segment
// cost (the minimum is taken over all splits).
func TestEstimateProperties(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		pw := rapid.StringOfN(rapid.OneOf(rapid.RuneFrom([]rune("aAzZ09!~ äpassword123qwertz")), rapid.Rune()), 0, 80, -1).Draw(rt, "pw")
		r := []rune(pw)
		if len(r) > MaxEstimate {
			r = r[:MaxEstimate]
		}
		e := Estimate(pw)
		if e < 0 {
			rt.Fatalf("negative estimate %v", e)
		}
		if e > brute(r)+eps {
			rt.Fatalf("estimate %v above brute force %v", e, brute(r))
		}
		if !near(Estimate(string(r)), e) {
			rt.Fatal("estimate depends on code points after MaxEstimate")
		}
		if len(r) >= 2 {
			k := len(r) / 2
			if e > brute(r[:k])+segmentCost+brute(r[k:])+eps {
				rt.Fatal("estimate above a two-segment split")
			}
		}
	})
}
