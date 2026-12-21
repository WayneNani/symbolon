package health

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/items"
)

// benchPasswords are typical vault passwords: generated ones, passphrases, words with digits and non-ASCII text.
var benchPasswords = []string{
	"Tr0ub4dor&3-0005-correct-horse", "kG8!vR2@pQ-7zT", "correct horse battery staple", "Sommer2024!",
	"p@ssw0rd", "qwertzuiop1234", "Zx9#mQ2$wL7&nB4^", "Grüße aus München 1999", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
}

// BenchmarkEstimate measures the strength estimate of one password (OI-85: allocations per estimate).
func BenchmarkEstimate(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		for _, pw := range benchPasswords {
			Estimate(pw)
		}
	}
}

// BenchmarkCheck2000 measures Check on a vault of 2000 logins without the breach check, as the apps run it after an
// unlock (OI-85).
func BenchmarkCheck2000(b *testing.B) {
	in := make([]Input, 0, 2000)
	for i := range 2000 {
		p := &items.Plain{Type: items.TypeLogin, Title: fmt.Sprintf("Site %04d", i),
			URLs: []string{fmt.Sprintf("https://site-%04d.example.org/login", i)},
			Fields: []items.Field{{Kind: items.KindUsername, Value: fmt.Sprintf("user%04d@example.org", i)},
				{Kind: items.KindPassword, Value: fmt.Sprintf("Tr0ub4dor&3-%04d-correct-horse", i)}}}
		in = append(in, Input{Vault: vaultA, Item: items.ID{byte(i), byte(i >> 8)}, Plain: p})
	}
	opt := Options{Now: now}
	opt.Sites, _ = Embedded()
	b.ReportAllocs()
	for b.Loop() {
		Check(context.Background(), in, opt)
	}
}

// Reference of the estimate before OI-85: lower and fold built new strings for every segment. The current
// implementation must give bit-identical results.
func refLower(s []rune) string {
	out := make([]rune, len(s))
	for i, r := range s {
		if classOf(r) == classUpper {
			r += 'a' - 'A'
		}
		out[i] = r
	}
	return string(out)
}

func refFold(w string) string {
	return strings.Map(func(r rune) rune {
		if m, ok := leet[r]; ok {
			return m
		}
		return r
	}, w)
}

func refKeyboard(s []rune) float64 {
	if len(s) < 4 {
		return inf
	}
	w := refLower(s)
	for _, row := range keyboardRows {
		if strings.Contains(string(row), w) {
			return keyboardBits + log2n(len(s)) + caps(s)
		}
	}
	return inf
}

func refWord(s []rune) float64 {
	w := refLower(s)
	if k, ok := wordRank[w]; ok {
		return math.Log2(float64(k)) + caps(s)
	}
	if k, ok := wordRank[refFold(w)]; ok {
		return math.Log2(float64(k)) + caps(s) + 1
	}
	return inf
}

func refEstimate(password string) float64 {
	seg := func(s []rune) float64 {
		c := brute(s)
		c = math.Min(c, repeat(s))
		c = math.Min(c, sequence(s))
		c = math.Min(c, refKeyboard(s))
		c = math.Min(c, year(s))
		return math.Min(c, refWord(s))
	}
	r := []rune(password)
	r = r[:min(len(r), MaxEstimate)]
	best := make([]float64, len(r)+1)
	for j := range len(r) {
		end := j + 1
		best[end] = seg(r[:end])
		for i := range end {
			best[end] = math.Min(best[end], best[i]+segmentCost+seg(r[i:end]))
		}
	}
	return best[len(r)]
}

// TestEstimateUnchanged: the allocation-free estimate (OI-85) equals the former one bit for bit, on the benchmark
// passwords, on every word of the list with capitals and l33t, and on random passwords.
func TestEstimateUnchanged(t *testing.T) {
	check := func(t interface{ Fatalf(string, ...any) }, pw string) {
		if got, want := Estimate(pw), refEstimate(pw); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("Estimate(%q) = %v, before OI-85 %v", pw, got, want)
		}
	}
	for _, pw := range benchPasswords {
		check(t, pw)
	}
	for _, w := range words {
		for _, pw := range []string{w, strings.ToUpper(w), strings.ToUpper(w[:1]) + w[1:], refFold(w),
			strings.NewReplacer("a", "@", "e", "3", "i", "!", "o", "0", "s", "$", "t", "+").Replace(w) + "ÄÖ" + w} {
			check(t, pw)
		}
	}
	rapid.Check(t, func(rt *rapid.T) {
		alphabet := []rune("aAzZ09!~ äpassword123qwertzQWERTZ@4310$5+7")
		check(rt, rapid.StringOfN(rapid.OneOf(rapid.RuneFrom(alphabet), rapid.Rune()), 0, 80, -1).Draw(rt, "pw"))
	})
}

// TestEstimateAllocations: an estimate of an ASCII password allocates only its code points and the table of the
// dynamic programming (OI-85), however many segments it has; the stack buffers are not moved to the heap.
func TestEstimateAllocations(t *testing.T) {
	pw := strings.Repeat("Tr0ub4dor&3-", 5)
	if n := testing.AllocsPerRun(10, func() { Estimate(pw) }); n > 2 {
		t.Fatalf("Estimate allocates %v times", n)
	}
	s := []rune("P@ssW0rd-qwertz")
	if n := testing.AllocsPerRun(10, func() { word(s); keyboard(s) }); n != 0 {
		t.Fatalf("word and keyboard allocate %v times", n)
	}
}
