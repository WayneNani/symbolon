package health

import (
	"bytes"
	"math"
	"slices"
	"unicode/utf8"
)

// Strength estimate (spec 10 §3, HE-7…HE-12): the minimum, over all splits of the password into segments, of the
// sum of the segment costs plus segmentCost bits for every segment after the first. A segment costs the cheapest of
// brute force over the classes it uses and the patterns repeat, sequence, keyboard row, year and word.

const (
	// MaxEstimate is the number of code points the estimate looks at (HE-7).
	MaxEstimate = 64
	// WeakBits is the threshold below which a password is weak (HE-11).
	WeakBits = 50
	// segmentCost is the cost of every segment after the first (HE-10).
	segmentCost = 2
)

// Character classes (HE-8), ordered so that the letter classes come first and the sequence classes before symbol.
const (
	classLower = iota
	classUpper
	classDigit
	classSymbol
	classOther
	numClasses
)

// cardinality is the number of characters of each class (HE-8).
var cardinality = [numClasses]float64{26, 26, 10, 33, 100}

// keyboardRows are the keyboard rows of HE-9 (US and German layouts) and their reverses, as bytes so that a
// segment is matched without converting it to a string (OI-85).
var keyboardRows = [][]byte{[]byte("qwertyuiop"), []byte("asdfghjkl"), []byte("zxcvbnm"), []byte("qwertzuiop"),
	[]byte("yxcvbnm"), []byte("poiuytrewq"), []byte("lkjhgfdsa"), []byte("mnbvcxz"), []byte("poiuztrewq"),
	[]byte("mnbvcxy")}

// segmentBuf is the size of the stack buffers that hold a lower-cased or folded segment: MaxEstimate ASCII code
// points fit, longer encodings (non-ASCII text) grow on the heap.
const segmentBuf = MaxEstimate

var (
	// keyboardBits is log2(2·L) with L = 43 letters in the five rows: the choice of row, start and direction.
	keyboardBits = math.Log2(2 * 43)
	// yearBits is log2 of the 200 years 1900…2099.
	yearBits = math.Log2(200)
	inf      = math.Inf(1)
)

// leet is the l33t folding of HE-9.
var leet = map[rune]rune{'@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '5': 's', '$': 's', '7': 't',
	'+': 't'}

// Estimate returns the strength estimate of a password in bits (HE-10). The empty password has 0 bits.
func Estimate(password string) float64 {
	r := []rune(password)
	r = r[:min(len(r), MaxEstimate)]
	best := make([]float64, len(r)+1)
	for j := range len(r) {
		end := j + 1
		best[end] = segment(r[:end])
		for i := range end {
			best[end] = math.Min(best[end], best[i]+segmentCost+segment(r[i:end]))
		}
	}
	return best[len(r)]
}

// Bits returns the estimate rounded down to whole bits (HE-11).
func Bits(password string) int { return int(Estimate(password)) }

// Weak reports whether a password is weak (HE-11).
func Weak(password string) bool { return Estimate(password) < WeakBits }

// segment returns the cost of one segment: the cheapest applicable pattern (HE-9).
func segment(s []rune) float64 {
	c := brute(s)
	c = math.Min(c, repeat(s))
	c = math.Min(c, sequence(s))
	c = math.Min(c, keyboard(s))
	c = math.Min(c, year(s))
	return math.Min(c, word(s))
}

// between reports whether lo ≤ v ≤ hi.
func between[T byte | rune](v, lo, hi T) bool {
	if v < lo {
		return false
	}
	return v <= hi
}

// classOf returns the class of a code point (HE-8).
func classOf(r rune) int {
	if between(r, 'a', 'z') {
		return classLower
	}
	if between(r, 'A', 'Z') {
		return classUpper
	}
	if between(r, '0', '9') {
		return classDigit
	}
	if between(r, ' ', '~') {
		return classSymbol
	}
	return classOther
}

// log2n returns log2 of a length.
func log2n(n int) float64 { return math.Log2(float64(n)) }

// brute is n · log2(P) with P the summed cardinality of the classes occurring in s.
func brute(s []rune) float64 {
	var seen [numClasses]bool
	for _, r := range s {
		seen[classOf(r)] = true
	}
	pool := 0.0
	for c, used := range seen {
		if used {
			pool += cardinality[c]
		}
	}
	return float64(len(s)) * math.Log2(pool)
}

// repeat is the cost of a run of one code point (at least 3).
func repeat(s []rune) float64 {
	if len(s) < 3 {
		return inf
	}
	for _, r := range s {
		if r != s[0] {
			return inf
		}
	}
	return math.Log2(cardinality[classOf(s[0])]) + log2n(len(s))
}

// sequence is the cost of an ascending or descending run (step 1) of at least 3 letters or digits of one class.
func sequence(s []rune) float64 {
	if len(s) < 3 {
		return inf
	}
	c := classOf(s[0])
	if c > classDigit {
		return inf
	}
	d := s[1] - s[0]
	if d*d != 1 {
		return inf
	}
	for i := range len(s) - 1 {
		if s[i+1]-s[i] != d {
			return inf
		}
	}
	if classOf(s[len(s)-1]) != c { // classes are contiguous ranges: a monotone run stays in one iff its ends do
		return inf
	}
	return math.Log2(cardinality[c]) + 1 + log2n(len(s))
}

// keyboard is the cost of at least 4 adjacent keys of a keyboard row, forwards or backwards.
func keyboard(s []rune) float64 {
	if len(s) < 4 {
		return inf
	}
	var buf [segmentBuf]byte
	w := lower(buf[:0], s)
	for _, row := range keyboardRows {
		if bytes.Contains(row, w) {
			return keyboardBits + log2n(len(s)) + caps(s)
		}
	}
	return inf
}

// year is the cost of a year 1900…2099.
func year(s []rune) float64 {
	if len(s) != 4 {
		return inf
	}
	v := 0
	for _, r := range s {
		if classOf(r) != classDigit {
			return inf
		}
		v = v*10 + int(r-'0')
	}
	if v < 1900 {
		return inf
	}
	if v > 2099 {
		return inf
	}
	return yearBits
}

// word is the cost of a word of the list, directly or after the l33t folding. The map lookups with string(w)
// do not allocate (OI-85).
func word(s []rune) float64 {
	var lw, fw [segmentBuf]byte
	w := lower(lw[:0], s)
	if k, ok := wordRank[string(w)]; ok {
		return math.Log2(float64(k)) + caps(s)
	}
	if k, ok := wordRank[string(fold(fw[:0], s))]; ok {
		return math.Log2(float64(k)) + caps(s) + 1
	}
	return inf
}

// lower appends the UTF-8 encoding of s with its ASCII letters lower-cased to dst.
func lower(dst []byte, s []rune) []byte {
	for _, r := range s {
		dst = utf8.AppendRune(dst, lowerRune(r))
	}
	return dst
}

// lowerRune lower-cases an ASCII letter.
func lowerRune(r rune) rune {
	if classOf(r) == classUpper {
		return r + 'a' - 'A'
	}
	return r
}

// fold appends the UTF-8 encoding of the l33t folding of the lower-cased s to dst. The folding maps digits and
// symbols only, never a letter, so folding each lower-cased code point equals folding the lower-cased string.
func fold(dst []byte, s []rune) []byte {
	for _, r := range s {
		r = lowerRune(r)
		if m, ok := leet[r]; ok {
			r = m
		}
		dst = utf8.AppendRune(dst, r)
	}
	return dst
}

// caps is the cost of the capitalisation of a matched segment: 0 without upper-case letters, 1 if all letters or
// only the first letter are upper case, otherwise the number of letters (HE-9).
func caps(s []rune) float64 {
	letters, upper := 0, 0
	for _, r := range s {
		c := classOf(r)
		if c > classUpper {
			continue
		}
		letters++
		if c == classUpper {
			upper++
		}
	}
	if upper < 1 {
		return 0
	}
	if letters-upper < 1 {
		return 1
	}
	if upper >= 2 {
		return float64(letters)
	}
	if classOf(s[slices.IndexFunc(s, isLetter)]) == classUpper {
		return 1
	}
	return float64(letters)
}

// isLetter reports whether r is an ASCII letter.
func isLetter(r rune) bool { return classOf(r) <= classUpper }
