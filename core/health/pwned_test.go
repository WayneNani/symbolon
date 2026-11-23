package health

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// suffix returns a valid 35-digit suffix that encodes i.
func suffix(i int) string { return fmt.Sprintf("%035X", i) }

func TestParseRange(t *testing.T) { // HE-19, HE-21
	a, b, c := suffix(1), suffix(2), suffix(3)
	valid := []struct {
		body string
		want map[string]uint64
	}{
		{a + ":5\r\n" + b + ":0\r\n" + c + ":123", map[string]uint64{a: 5, b: 0, c: 123}},
		{a + ":5\n" + b + ":0\n", map[string]uint64{a: 5, b: 0}},
		{a + ":5\r\n", map[string]uint64{a: 5}},
		{a + ":0005\r", map[string]uint64{a: 5}},
		{a + ":9999999999", map[string]uint64{a: 9999999999}},
		{"0123456789ABCDEF0123456789ABCDEF012:1", map[string]uint64{"0123456789ABCDEF0123456789ABCDEF012": 1}},
	}
	for _, tc := range valid {
		r, err := ParseRange([]byte(tc.body))
		if err != nil {
			t.Errorf("%q: %v", tc.body, err)
			continue
		}
		for s, want := range tc.want {
			if got := r.Count(s); got != want {
				t.Errorf("%q: count of %s = %d, want %d", tc.body, s, got, want)
			}
		}
		if r.Count(suffix(99)) != 0 {
			t.Error("absent suffix has a count")
		}
	}
	invalid := []string{
		"",
		"\n",
		"\r\n",
		a + ":5\n\n",
		a + ":5\n\n" + b + ":1",
		a,
		a + ":",
		a + ":12345678901",
		a + ":-1",
		a + ":+1",
		a + ": 1",
		a + ":1 ",
		a + ":1:2",
		a + ":1/",
		a + ":1\x3a",
		strings.ToLower(a[:34]) + "a:1",
		a[:34] + "G:1",
		a[:34] + "/:1",
		a[:34] + "@:1",
		a[:34] + "::1",
		a[:34] + ":1",
		a + "0:1",
		a + ":1\r\n" + a + ":2\r\n",
		a + ":1\r\r\n",
		"\xff" + a[1:] + ":1",
	}
	for _, body := range invalid {
		if _, err := ParseRange([]byte(body)); !errors.Is(err, ErrRange) {
			t.Errorf("invalid %q accepted: %v", body, err)
		}
	}
}

// TestRangeLimits: MaxRangeEntries lines are accepted, one more is rejected; a body above MaxRangeBytes is rejected
// before anything is allocated (HE-18, HE-20).
func TestRangeLimits(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxRangeEntries; i++ {
		fmt.Fprintf(&b, "%s:1\n", suffix(i))
	}
	full := b.String()
	if len(full) > MaxRangeBytes {
		t.Fatal("test body too large")
	}
	r, err := ParseRange([]byte(full))
	if err != nil || r.Count(suffix(MaxRangeEntries-1)) != 1 {
		t.Fatalf("full body: %v", err)
	}
	if _, err := ParseRange([]byte(full + suffix(MaxRangeEntries) + ":1")); !errors.Is(err, ErrRange) {
		t.Fatalf("MaxRangeEntries+1 accepted: %v", err)
	}
	over := []byte(strings.Repeat("x", MaxRangeBytes+1))
	if _, err := ParseRange(over); !errors.Is(err, ErrRange) {
		t.Fatal("oversized body accepted")
	}
	if n := testing.AllocsPerRun(5, func() { _, _ = ParseRange(over) }); n != 0 {
		t.Fatalf("oversized body allocates %v times", n)
	}
	exact := []byte(strings.Repeat("x", MaxRangeBytes))
	if n := testing.AllocsPerRun(5, func() { _, _ = ParseRange(exact) }); n == 0 {
		t.Fatal("a body of exactly MaxRangeBytes is not parsed")
	}
}

// TestRangeRoundTrip: any set of distinct suffixes with counts, formatted as the service does (CRLF), parses back
// to the same counts.
func TestRangeRoundTrip(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		m := rapid.MapOfN(rapid.IntRange(0, 1<<30), rapid.Uint64Range(0, 9999999999), 1, 200).Draw(rt, "entries")
		var b strings.Builder
		for k, v := range m {
			fmt.Fprintf(&b, "%s:%d\r\n", suffix(k), v)
		}
		r, err := ParseRange([]byte(b.String()))
		if err != nil {
			rt.Fatal(err)
		}
		for k, v := range m {
			if r.Count(suffix(k)) != v {
				rt.Fatalf("count of %d", k)
			}
		}
	})
}
